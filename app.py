"""
LifeLink Customer Support backend.

Flow implemented here:
1. Customer taps "Customer Support" in the app -> POST /api/support/request
   -> a SupportTicket is created and an email goes out to every registered
      agent with a one-time claim link.
2. Whichever agent clicks the link first (GET /support/claim/<token>) gets
   assigned. The token is invalidated in the same DB transaction, so a
   second agent clicking sees "already claimed".
3. Customer <-> agent chat happens over Socket.IO, scoped to that ticket.
4. Agent <-> agent internal chat is a separate Socket.IO room space, only
   reachable by users with role == 'agent'.

Run locally:
    pip install -r requirements.txt
    cp .env.example .env   # then fill in real values
    python app.py
"""

import os
import uuid
from datetime import datetime, timedelta

from dotenv import load_dotenv
load_dotenv()

from flask import Flask, request, jsonify, render_template, session, redirect, url_for
from flask_sqlalchemy import SQLAlchemy
from flask_socketio import SocketIO, join_room, emit
from flask_jwt_extended import (
    JWTManager, create_access_token, decode_token,
    jwt_required, get_jwt_identity
)
from flask_login import (
    LoginManager, UserMixin, login_user, logout_user,
    login_required, current_user
)
from flask_mail import Mail, Message
from werkzeug.security import generate_password_hash, check_password_hash

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'dev-only-not-safe')
app.config['SQLALCHEMY_DATABASE_URI'] = os.environ.get('DATABASE_URL', 'sqlite:///support.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

app.config['JWT_SECRET_KEY'] = os.environ.get('JWT_SECRET_KEY', 'dev-only-not-safe-jwt')
app.config['JWT_ACCESS_TOKEN_EXPIRES'] = timedelta(days=30)  # mobile app: long-lived

app.config['MAIL_SERVER'] = os.environ.get('MAIL_SERVER', 'smtp.gmail.com')
app.config['MAIL_PORT'] = int(os.environ.get('MAIL_PORT', 587))
app.config['MAIL_USE_TLS'] = os.environ.get('MAIL_USE_TLS', 'true').lower() == 'true'
app.config['MAIL_USERNAME'] = os.environ.get('MAIL_USERNAME')
app.config['MAIL_PASSWORD'] = os.environ.get('MAIL_PASSWORD')
app.config['MAIL_DEFAULT_SENDER'] = os.environ.get('MAIL_DEFAULT_SENDER', app.config['MAIL_USERNAME'])

AGENT_ACCESS_CODE = os.environ.get('AGENT_ACCESS_CODE', 'lifelink-agent-2026')
PUBLIC_BASE_URL = os.environ.get('PUBLIC_BASE_URL', 'http://localhost:5000')
APP_DEEPLINK_SCHEME = os.environ.get('APP_DEEPLINK_SCHEME', 'lifelink')

db = SQLAlchemy(app)
jwt = JWTManager(app)
mail = Mail(app)
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='eventlet')

# Session-based login, used by the browser website (separate from the JWT
# API the React Native app uses). Same User table, two auth mechanisms.
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'web_login'

# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False)
    name = db.Column(db.String(120), nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default='customer')  # 'customer' | 'agent'
    is_active = db.Column(db.Boolean, default=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    def to_public(self):
        return {"id": self.id, "name": self.name, "email": self.email, "role": self.role}


class SupportTicket(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    customer_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    agent_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    status = db.Column(db.String(20), default='pending')  # pending | claimed | closed
    claim_token = db.Column(db.String(64), unique=True, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    claimed_at = db.Column(db.DateTime, nullable=True)

    def to_public(self):
        return {
            "id": self.id,
            "status": self.status,
            "customer_id": self.customer_id,
            "agent_id": self.agent_id,
            "agent_name": self.agent.name if self.agent_id else None,
            "created_at": self.created_at.isoformat(),
        }


SupportTicket.customer = db.relationship('User', foreign_keys=[SupportTicket.customer_id])
SupportTicket.agent = db.relationship('User', foreign_keys=[SupportTicket.agent_id])


class TicketMessage(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    ticket_id = db.Column(db.Integer, db.ForeignKey('support_ticket.id'), nullable=False)
    sender_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    content = db.Column(db.Text, nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

    def to_public(self):
        sender = User.query.get(self.sender_id)
        return {
            "id": self.id,
            "ticket_id": self.ticket_id,
            "sender_id": self.sender_id,
            "sender_name": sender.name if sender else "Unknown",
            "content": self.content,
            "timestamp": self.timestamp.isoformat(),
        }


class AgentMessage(db.Model):
    """Internal agent <-> agent chat, separate from customer tickets."""
    id = db.Column(db.Integer, primary_key=True)
    sender_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    receiver_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    content = db.Column(db.Text, nullable=False)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)

    def to_public(self):
        sender = User.query.get(self.sender_id)
        return {
            "id": self.id,
            "sender_id": self.sender_id,
            "sender_name": sender.name if sender else "Unknown",
            "receiver_id": self.receiver_id,
            "content": self.content,
            "timestamp": self.timestamp.isoformat(),
        }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def user_from_jwt_identity():
    uid = get_jwt_identity()
    return User.query.get(int(uid))


def send_ticket_claim_emails(ticket: SupportTicket):
    agents = User.query.filter_by(role='agent', is_active=True).all()
    if not agents:
        app.logger.warning("No agents registered - support ticket %s has nobody to notify.", ticket.id)
        return

    claim_url = f"{PUBLIC_BASE_URL}/support/claim/{ticket.claim_token}"
    customer = User.query.get(ticket.customer_id)

    for agent in agents:
        msg = Message(
            subject=f"[LifeLink Support] New request from {customer.name}",
            recipients=[agent.email],
            body=(
                f"A customer needs support.\n\n"
                f"Customer: {customer.name} ({customer.email})\n"
                f"Requested at: {ticket.created_at.strftime('%Y-%m-%d %H:%M UTC')}\n\n"
                f"Claim this ticket (first click wins, link expires once claimed):\n{claim_url}\n"
            ),
        )
        try:
            mail.send(msg)
        except Exception as e:
            app.logger.error("Failed to email agent %s: %s", agent.email, e)


@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


# ---------------------------------------------------------------------------
# Website (browser) - session-based login, agent team chat, customer chat.
# This is separate from the JWT API below, which the React Native app uses.
# Both talk to the same database, so an account works on either surface.
# ---------------------------------------------------------------------------

@app.route('/register/customer', methods=['GET', 'POST'])
def web_register_customer():
    if current_user.is_authenticated:
        return redirect(url_for('web_home'))
    error = None
    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')
        name = request.form.get('name')
        if not email or not password or not name:
            error = "All fields are required."
        elif User.query.filter_by(email=email).first():
            error = "An account with this email already exists."
        else:
            user = User(email=email, name=name, role='customer')
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            login_user(user)
            return redirect(url_for('web_home'))
    return render_template('web_register.html', role='customer', error=error)


@app.route('/register/agent', methods=['GET', 'POST'])
def web_register_agent():
    if current_user.is_authenticated:
        return redirect(url_for('web_home'))
    error = None
    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')
        name = request.form.get('name')
        access_code = request.form.get('access_code')
        if not email or not password or not name or not access_code:
            error = "All fields are required."
        elif access_code != AGENT_ACCESS_CODE:
            error = "Invalid access code."
        elif User.query.filter_by(email=email).first():
            error = "An account with this email already exists."
        else:
            user = User(email=email, name=name, role='agent')
            user.set_password(password)
            db.session.add(user)
            db.session.commit()
            login_user(user)
            return redirect(url_for('web_home'))
    return render_template('web_register.html', role='agent', error=error)


@app.route('/login', methods=['GET', 'POST'])
def web_login():
    if current_user.is_authenticated:
        return redirect(url_for('web_home'))
    error = None
    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')
        user = User.query.filter_by(email=email).first()
        if user and user.check_password(password):
            login_user(user)
            return redirect(url_for('web_home'))
        error = "Invalid email or password."
    return render_template('web_login.html', error=error)


@app.route('/logout')
@login_required
def web_logout():
    logout_user()
    return redirect(url_for('web_login'))


@app.route('/')
@login_required
def web_home():
    if current_user.role == 'agent':
        return redirect(url_for('web_team'))
    return redirect(url_for('web_support'))


# --- Agent team chat (web) ---

@app.route('/team')
@login_required
def web_team():
    if current_user.role != 'agent':
        return redirect(url_for('web_home'))
    agents = User.query.filter(User.role == 'agent', User.id != current_user.id).all()
    return render_template('team_list.html', agents=agents)


@app.route('/team/chat/<int:other_id>')
@login_required
def web_team_chat(other_id):
    if current_user.role != 'agent':
        return redirect(url_for('web_home'))
    other = User.query.filter_by(id=other_id, role='agent').first_or_404()
    history = AgentMessage.query.filter(
        db.or_(
            db.and_(AgentMessage.sender_id == current_user.id, AgentMessage.receiver_id == other.id),
            db.and_(AgentMessage.sender_id == other.id, AgentMessage.receiver_id == current_user.id),
        )
    ).order_by(AgentMessage.timestamp).all()
    return render_template('team_chat.html', other=other, history=[m.to_public() for m in history])


# --- Customer support (web) ---

@app.route('/support')
@login_required
def web_support():
    if current_user.role != 'customer':
        return redirect(url_for('web_home'))
    ticket = SupportTicket.query.filter_by(customer_id=current_user.id).filter(
        SupportTicket.status.in_(['pending', 'claimed'])
    ).order_by(SupportTicket.created_at.desc()).first()
    return render_template('customer_support.html', ticket=ticket)


@app.route('/support/request-web', methods=['POST'])
@login_required
def web_support_request():
    if current_user.role != 'customer':
        return redirect(url_for('web_home'))
    existing = SupportTicket.query.filter_by(customer_id=current_user.id).filter(
        SupportTicket.status.in_(['pending', 'claimed'])
    ).first()
    if not existing:
        ticket = SupportTicket(customer_id=current_user.id, status='pending', claim_token=uuid.uuid4().hex)
        db.session.add(ticket)
        db.session.commit()
        send_ticket_claim_emails(ticket)
    return redirect(url_for('web_support'))


@app.route('/support/chat/<int:ticket_id>')
@login_required
def web_ticket_chat(ticket_id):
    ticket = SupportTicket.query.get_or_404(ticket_id)
    if current_user.id not in (ticket.customer_id, ticket.agent_id):
        return redirect(url_for('web_home'))
    history = TicketMessage.query.filter_by(ticket_id=ticket.id).order_by(TicketMessage.timestamp).all()
    other_name = ticket.agent.name if current_user.id == ticket.customer_id else ticket.customer.name
    return render_template('ticket_chat.html', ticket=ticket, other_name=other_name,
                            history=[m.to_public() for m in history])


# ---------------------------------------------------------------------------
# Auth API (used by the React Native app)
# ---------------------------------------------------------------------------

@app.route('/api/auth/register/customer', methods=['POST'])
def register_customer():
    data = request.get_json(force=True)
    email, password, name = data.get('email'), data.get('password'), data.get('name')
    if not email or not password or not name:
        return jsonify({"error": "email, password and name are required"}), 400
    if User.query.filter_by(email=email).first():
        return jsonify({"error": "An account with this email already exists"}), 409
    user = User(email=email, name=name, role='customer')
    user.set_password(password)
    db.session.add(user)
    db.session.commit()
    token = create_access_token(identity=str(user.id))
    return jsonify({"token": token, "user": user.to_public()}), 201


@app.route('/api/auth/register/agent', methods=['POST'])
def register_agent():
    data = request.get_json(force=True)
    email, password, name, access_code = (
        data.get('email'), data.get('password'), data.get('name'), data.get('access_code')
    )
    if not email or not password or not name or not access_code:
        return jsonify({"error": "email, password, name and access_code are required"}), 400
    if access_code != AGENT_ACCESS_CODE:
        return jsonify({"error": "Invalid access code"}), 403
    if User.query.filter_by(email=email).first():
        return jsonify({"error": "An account with this email already exists"}), 409
    user = User(email=email, name=name, role='agent')
    user.set_password(password)
    db.session.add(user)
    db.session.commit()
    token = create_access_token(identity=str(user.id))
    return jsonify({"token": token, "user": user.to_public()}), 201


@app.route('/api/auth/login', methods=['POST'])
def api_login():
    data = request.get_json(force=True)
    email, password = data.get('email'), data.get('password')
    user = User.query.filter_by(email=email).first()
    if not user or not user.check_password(password):
        return jsonify({"error": "Invalid credentials"}), 401
    token = create_access_token(identity=str(user.id))
    return jsonify({"token": token, "user": user.to_public()})


@app.route('/api/auth/me', methods=['GET'])
@jwt_required()
def api_me():
    user = user_from_jwt_identity()
    return jsonify(user.to_public())


# ---------------------------------------------------------------------------
# Support ticket API
# ---------------------------------------------------------------------------

@app.route('/api/support/request', methods=['POST'])
@jwt_required()
def create_support_request():
    user = user_from_jwt_identity()
    if user.role != 'customer':
        return jsonify({"error": "Only customers can open a support request"}), 403

    # Reuse an existing open ticket for this customer instead of spamming new ones.
    existing = SupportTicket.query.filter_by(customer_id=user.id).filter(
        SupportTicket.status.in_(['pending', 'claimed'])
    ).first()
    if existing:
        return jsonify(existing.to_public()), 200

    ticket = SupportTicket(customer_id=user.id, status='pending', claim_token=uuid.uuid4().hex)
    db.session.add(ticket)
    db.session.commit()

    send_ticket_claim_emails(ticket)
    return jsonify(ticket.to_public()), 201


@app.route('/api/support/ticket/<int:ticket_id>', methods=['GET'])
@jwt_required()
def get_ticket(ticket_id):
    user = user_from_jwt_identity()
    ticket = SupportTicket.query.get_or_404(ticket_id)
    if user.id not in (ticket.customer_id, ticket.agent_id):
        return jsonify({"error": "Not authorized to view this ticket"}), 403
    return jsonify(ticket.to_public())


@app.route('/api/support/ticket/<int:ticket_id>/messages', methods=['GET'])
@jwt_required()
def get_ticket_messages(ticket_id):
    user = user_from_jwt_identity()
    ticket = SupportTicket.query.get_or_404(ticket_id)
    if user.id not in (ticket.customer_id, ticket.agent_id):
        return jsonify({"error": "Not authorized"}), 403
    msgs = TicketMessage.query.filter_by(ticket_id=ticket_id).order_by(TicketMessage.timestamp).all()
    return jsonify([m.to_public() for m in msgs])


@app.route('/api/support/ticket/<int:ticket_id>/close', methods=['POST'])
@jwt_required()
def close_ticket(ticket_id):
    user = user_from_jwt_identity()
    ticket = SupportTicket.query.get_or_404(ticket_id)
    if user.id != ticket.agent_id:
        return jsonify({"error": "Only the assigned agent can close this ticket"}), 403
    ticket.status = 'closed'
    db.session.commit()
    return jsonify(ticket.to_public())


# ---------------------------------------------------------------------------
# The email link agents click - plain web page, not the mobile API
# ---------------------------------------------------------------------------

@app.route('/support/claim/<token>', methods=['GET', 'POST'])
def claim_ticket(token):
    ticket = SupportTicket.query.filter_by(claim_token=token).first()

    if not ticket:
        return render_template('claim_result.html',
                                heading="Link no longer valid",
                                message="This support request has already been claimed by another "
                                        "agent, or the link is invalid."), 410

    agent = None
    if current_user.is_authenticated and current_user.role == 'agent':
        agent = current_user

    if request.method == 'POST' and not agent:
        email = request.form.get('email')
        password = request.form.get('password')
        candidate = User.query.filter_by(email=email, role='agent').first()
        if candidate and candidate.check_password(password):
            login_user(candidate)
            agent = candidate
        else:
            return render_template('agent_login.html', token=token, error="Invalid agent credentials")

    if not agent:
        return render_template('agent_login.html', token=token, error=None)

    # Atomic-ish claim: re-check status right before writing, still guarded by
    # the unique claim_token lookup above so two simultaneous clicks can't
    # both succeed once the first commit lands.
    if ticket.status != 'pending':
        return render_template('claim_result.html',
                                heading="Already claimed",
                                message=f"This ticket was already picked up by "
                                         f"{ticket.agent.name if ticket.agent else 'another agent'}."), 200

    ticket.status = 'claimed'
    ticket.agent_id = agent.id
    ticket.claimed_at = datetime.utcnow()
    ticket.claim_token = None  # invalidate the link for everyone else
    db.session.commit()

    deep_link = f"{APP_DEEPLINK_SCHEME}://support/chat/{ticket.id}"
    web_link = url_for('web_ticket_chat', ticket_id=ticket.id)
    return render_template('claim_result.html',
                            heading="Ticket claimed!",
                            message=f"You're now connected with {ticket.customer.name}.",
                            deep_link=deep_link,
                            web_link=web_link)


# ---------------------------------------------------------------------------
# Agent directory (for the internal team-chat contact list)
# ---------------------------------------------------------------------------

@app.route('/api/agents', methods=['GET'])
@jwt_required()
def list_agents():
    user = user_from_jwt_identity()
    if user.role != 'agent':
        return jsonify({"error": "Agents only"}), 403
    agents = User.query.filter(User.role == 'agent', User.id != user.id).all()
    return jsonify([a.to_public() for a in agents])


@app.route('/api/agents/messages/<int:other_id>', methods=['GET'])
@jwt_required()
def agent_message_history(other_id):
    user = user_from_jwt_identity()
    if user.role != 'agent':
        return jsonify({"error": "Agents only"}), 403
    msgs = AgentMessage.query.filter(
        db.or_(
            db.and_(AgentMessage.sender_id == user.id, AgentMessage.receiver_id == other_id),
            db.and_(AgentMessage.sender_id == other_id, AgentMessage.receiver_id == user.id),
        )
    ).order_by(AgentMessage.timestamp).all()
    return jsonify([m.to_public() for m in msgs])


# ---------------------------------------------------------------------------
# Socket.IO - real-time chat
#
# Every event carries a JWT ("token") in its payload so we don't have to
# fight Flask-SocketIO's connection-scoped auth; each event is verified
# independently.
# ---------------------------------------------------------------------------

def _user_from_socket_token(data):
    """Resolve the acting user from a JWT (React Native app) if present,
    otherwise fall back to the browser's logged-in session (website)."""
    token = data.get('token')
    if token:
        try:
            decoded = decode_token(token)
            return User.query.get(int(decoded['sub']))
        except Exception:
            return None
    if current_user.is_authenticated:
        return current_user
    return None


@socketio.on('join_ticket')
def handle_join_ticket(data):
    user = _user_from_socket_token(data)
    ticket = SupportTicket.query.get(data.get('ticket_id'))
    if not user or not ticket or user.id not in (ticket.customer_id, ticket.agent_id):
        emit('error', {"message": "Not authorized for this ticket"})
        return
    join_room(f"ticket-{ticket.id}")


@socketio.on('ticket_message')
def handle_ticket_message(data):
    user = _user_from_socket_token(data)
    ticket = SupportTicket.query.get(data.get('ticket_id'))
    content = (data.get('msg') or '').strip()
    if not user or not ticket or not content or user.id not in (ticket.customer_id, ticket.agent_id):
        emit('error', {"message": "Not authorized or empty message"})
        return

    tmsg = TicketMessage(ticket_id=ticket.id, sender_id=user.id, content=content)
    db.session.add(tmsg)
    db.session.commit()

    emit('ticket_message', tmsg.to_public(), room=f"ticket-{ticket.id}")


@socketio.on('join_agent_room')
def handle_join_agent_room(data):
    user = _user_from_socket_token(data)
    other_id = data.get('other_id')
    if not user or user.role != 'agent' or not other_id:
        emit('error', {"message": "Not authorized"})
        return
    room = f"agentdm-{'-'.join(str(x) for x in sorted([user.id, int(other_id)]))}"
    join_room(room)


@socketio.on('agent_message')
def handle_agent_message(data):
    user = _user_from_socket_token(data)
    receiver_id = data.get('receiver_id')
    content = (data.get('msg') or '').strip()
    if not user or user.role != 'agent' or not receiver_id or not content:
        emit('error', {"message": "Not authorized or empty message"})
        return
    receiver = User.query.get(receiver_id)
    if not receiver or receiver.role != 'agent':
        emit('error', {"message": "Receiver is not an agent"})
        return

    amsg = AgentMessage(sender_id=user.id, receiver_id=receiver.id, content=content)
    db.session.add(amsg)
    db.session.commit()

    room = f"agentdm-{'-'.join(str(x) for x in sorted([user.id, receiver.id]))}"
    emit('agent_message', amsg.to_public(), room=room)


# ---------------------------------------------------------------------------

@app.route('/health')
def health():
    return jsonify({"status": "ok"})


# Create tables on import - this runs whether the app is started via
# `python app.py` (local dev) or via gunicorn on Render/Railway, since
# gunicorn imports this module directly and never executes __main__.
with app.app_context():
    db.create_all()


if __name__ == '__main__':
    socketio.run(app, host='0.0.0.0', port=int(os.environ.get('PORT', 5000)), debug=True)