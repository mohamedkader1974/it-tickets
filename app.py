from flask import Flask, render_template, request, redirect, url_for, flash, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, login_user, logout_user, login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
from functools import wraps
import os

app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-secret-key-change-in-production'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///helpdesk.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

# ==================== MODELS ====================
class Department(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), unique=True, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    
    users = db.relationship('User', backref='department', lazy=True)
    
    def __repr__(self):
        return f'<Department {self.name}>'


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(200), nullable=False)
    full_name = db.Column(db.String(120), nullable=False)
    role = db.Column(db.String(20), nullable=False, default='employee')  # admin, support, employee
    department_id = db.Column(db.Integer, db.ForeignKey('department.id'), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    is_active = db.Column(db.Boolean, default=True)
    
    created_tickets = db.relationship('Ticket', foreign_keys='Ticket.created_by', backref='creator', lazy=True)
    assigned_tickets = db.relationship('Ticket', foreign_keys='Ticket.assigned_to', backref='assigned_agent', lazy=True)
    resolved_tickets = db.relationship('Ticket', foreign_keys='Ticket.resolved_by', backref='resolver', lazy=True)
    seen_tickets = db.relationship('Ticket', foreign_keys='Ticket.seen_by', backref='seen_agent', lazy=True)
    
    def __repr__(self):
        return f'<User {self.username}>'
    
    def set_password(self, password):
        self.password_hash = generate_password_hash(password)
    
    def check_password(self, password):
        return check_password_hash(self.password_hash, password)
    
    def is_authenticated(self):
        return True
    
    def is_active_user(self):
        return self.is_active
    
    def get_id(self):
        return str(self.id)


class Ticket(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200), nullable=False)
    description = db.Column(db.Text, nullable=False)
    issue_type = db.Column(db.String(50), nullable=False)  # Hardware, Software, Network, Other
    priority = db.Column(db.String(20), nullable=False, default='Normal')  # Low, Normal, High, Critical
    status = db.Column(db.String(20), nullable=False, default='Open')  # Open, In Progress, Resolved, Closed
    room_number = db.Column(db.String(50), nullable=False)
    solution = db.Column(db.Text, nullable=True)
    created_by = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    assigned_to = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    resolved_by = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    resolved_at = db.Column(db.DateTime, nullable=True)
    seen_by = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    seen_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    def __repr__(self):
        return f'<Ticket {self.title}>'


# ==================== LOGIN MANAGER ====================
@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


# ==================== DECORATORS ====================
def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or current_user.role != 'admin':
            flash('ليس لديك صلاحية للوصول إلى هذه الصفحة', 'danger')
            return redirect(url_for('dashboard'))
        return f(*args, **kwargs)
    return decorated_function


# ==================== ROUTES ====================

@app.route('/')
def index():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username')
        email = request.form.get('email')
        password = request.form.get('password')
        confirm_password = request.form.get('confirm_password')
        full_name = request.form.get('full_name')
        department_id = request.form.get('department_id')
        
        if not all([username, email, password, full_name]):
            flash('جميع الحقول مطلوبة', 'danger')
            return redirect(url_for('register'))
        
        if password != confirm_password:
            flash('كلمات المرور غير متطابقة', 'danger')
            return redirect(url_for('register'))
        
        if User.query.filter_by(username=username).first():
            flash('اسم المستخدم موجود بالفعل', 'danger')
            return redirect(url_for('register'))
        
        if User.query.filter_by(email=email).first():
            flash('البريد الإلكتروني مسجل بالفعل', 'danger')
            return redirect(url_for('register'))
        
        user = User(username=username, email=email, full_name=full_name, department_id=department_id if department_id else None)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()
        
        flash('تم إنشاء الحساب بنجاح. يرجى تسجيل الدخول', 'success')
        return redirect(url_for('login'))
    
    departments = Department.query.all()
    return render_template('register.html', departments=departments)


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = (request.form.get('username') or '').strip()
        password = (request.form.get('password') or '').strip()

        if not username or not password:
            flash('اسم المستخدم وكلمة المرور مطلوبان', 'danger')
            return redirect(url_for('login'))

        # Allow login by username or email
        user = User.query.filter((User.username == username) | (User.email == username)).first()

        if user and user.check_password(password):
            if not user.is_active:
                flash('حسابك معطل', 'danger')
                return redirect(url_for('login'))
            login_user(user)
            return redirect(url_for('dashboard'))
        else:
            flash('بيانات المستخدم غير صحيحة', 'danger')

    return render_template('login.html')


@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('تم تسجيل الخروج بنجاح', 'success')
    return redirect(url_for('login'))


@app.route('/dashboard')
@login_required
def dashboard():
    total_tickets = Ticket.query.count()
    open_tickets = Ticket.query.filter_by(status='Open').count()
    in_progress_tickets = Ticket.query.filter_by(status='In Progress').count()
    resolved_tickets = Ticket.query.filter_by(status='Resolved').count()
    closed_tickets = Ticket.query.filter_by(status='Closed').count()
    
    if current_user.role == 'employee':
        user_tickets = Ticket.query.filter_by(created_by=current_user.id).all()
    elif current_user.role == 'support':
        user_tickets = Ticket.query.filter_by(assigned_to=current_user.id).all()
    else:  # admin
        user_tickets = Ticket.query.all()
    
    return render_template('dashboard.html', 
                         total_tickets=total_tickets,
                         open_tickets=open_tickets,
                         in_progress_tickets=in_progress_tickets,
                         resolved_tickets=resolved_tickets,
                         closed_tickets=closed_tickets,
                         user_tickets=user_tickets)


@app.route('/tickets')
@login_required
def tickets():
    status_filter = request.args.get('status', 'all')
    
    if current_user.role == 'employee':
        query = Ticket.query.filter_by(created_by=current_user.id)
    elif current_user.role == 'support':
        query = Ticket.query.filter_by(assigned_to=current_user.id)
    else:  # admin
        query = Ticket.query
    
    if status_filter != 'all':
        query = query.filter_by(status=status_filter)
    
    tickets_list = query.order_by(Ticket.created_at.desc()).all()
    return render_template('tickets.html', tickets=tickets_list, status_filter=status_filter)


@app.route('/ticket/create', methods=['GET', 'POST'])
@login_required
def create_ticket():
    if request.method == 'POST':
        title = request.form.get('title')
        description = request.form.get('description')
        issue_type = request.form.get('issue_type')
        priority = request.form.get('priority')
        room_number = request.form.get('room_number')
        
        if not all([title, description, issue_type, priority, room_number]):
            flash('جميع الحقول مطلوبة', 'danger')
            return redirect(url_for('create_ticket'))
        
        ticket = Ticket(
            title=title,
            description=description,
            issue_type=issue_type,
            priority=priority,
            room_number=room_number,
            created_by=current_user.id
        )
        db.session.add(ticket)
        db.session.commit()
        
        flash('تم إنشاء التذكرة بنجاح', 'success')
        return redirect(url_for('ticket_details', ticket_id=ticket.id))
    
    return render_template('create_ticket.html')


@app.route('/ticket/<int:ticket_id>', methods=['GET', 'POST'])
@login_required
def ticket_details(ticket_id):
    ticket = Ticket.query.get_or_404(ticket_id)
    
    # Check permission
    if current_user.role == 'employee' and ticket.created_by != current_user.id:
        flash('ليس لديك صلاحية للوصول إلى هذه التذكرة', 'danger')
        return redirect(url_for('tickets'))
    
    # Auto-mark as in progress for support users viewing open tickets
    if current_user.role == 'support' and ticket.status == 'Open' and not ticket.seen_by:
        ticket.status = 'In Progress'
        ticket.seen_by = current_user.id
        ticket.seen_at = datetime.utcnow()
        db.session.commit()
    
    if request.method == 'POST':
        # Only support and admin can update
        if current_user.role not in ['support', 'admin']:
            flash('ليس لديك صلاحية لتحديث التذاكر', 'danger')
            return redirect(url_for('ticket_details', ticket_id=ticket_id))
        
        action = request.form.get('action')
        
        if action == 'assign':
            assigned_to = request.form.get('assigned_to')
            if assigned_to:
                ticket.assigned_to = int(assigned_to)
                ticket.status = 'In Progress'
                db.session.commit()
                flash('تم تعيين التذكرة بنجاح', 'success')
        
        elif action == 'update_status':
            status = request.form.get('status')
            if status:
                ticket.status = status
                db.session.commit()
                flash('تم تحديث الحالة بنجاح', 'success')
        
        elif action == 'resolve':
            solution = request.form.get('solution')
            if not solution:
                flash('يجب كتابة الحل الأول', 'danger')
                return redirect(url_for('ticket_details', ticket_id=ticket_id))
            
            ticket.solution = solution
            ticket.status = 'Resolved'
            ticket.resolved_by = current_user.id
            ticket.resolved_at = datetime.utcnow()
            db.session.commit()
            flash('تم حل التذكرة بنجاح', 'success')
        
        elif action == 'close':
            if not ticket.solution:
                flash('لا يمكن إغلاق التذكرة بدون كتابة حل', 'danger')
                return redirect(url_for('ticket_details', ticket_id=ticket_id))
            
            ticket.status = 'Closed'
            db.session.commit()
            flash('تم إغلاق التذكرة بنجاح', 'success')
        
        return redirect(url_for('ticket_details', ticket_id=ticket_id))
    
    support_staff = User.query.filter_by(role='support').all()
    return render_template('ticket_details.html', ticket=ticket, support_staff=support_staff)


@app.route('/departments', methods=['GET', 'POST'])
@login_required
@admin_required
def departments():
    if request.method == 'POST':
        action = request.form.get('action')
        
        if action == 'add':
            name = request.form.get('name')
            if not name:
                flash('اسم القسم مطلوب', 'danger')
                return redirect(url_for('departments'))
            
            if Department.query.filter_by(name=name).first():
                flash('القسم موجود بالفعل', 'danger')
                return redirect(url_for('departments'))
            
            dept = Department(name=name)
            db.session.add(dept)
            db.session.commit()
            flash('تم إضافة القسم بنجاح', 'success')
        
        elif action == 'delete':
            dept_id = request.form.get('dept_id')
            dept = Department.query.get(dept_id)
            if dept:
                db.session.delete(dept)
                db.session.commit()
                flash('تم حذف القسم بنجاح', 'success')
        
        return redirect(url_for('departments'))
    
    departments_list = Department.query.all()
    return render_template('departments.html', departments=departments_list)


@app.route('/users')
@login_required
@admin_required
def users():
    users_list = User.query.all()
    return render_template('users.html', users=users_list)


@app.route('/admin/add-user', methods=['GET', 'POST'])
@login_required
@admin_required
def add_user():
    if request.method == 'POST':
        username = request.form.get('username')
        email = request.form.get('email')
        password = request.form.get('password')
        full_name = request.form.get('full_name')
        role = request.form.get('role')
        department_id = request.form.get('department_id')
        
        # Validation
        if not all([username, email, password, full_name, role]):
            flash('جميع الحقول مطلوبة', 'danger')
            return redirect(url_for('add_user'))
        
        # Check if username exists
        if User.query.filter_by(username=username).first():
            flash('اسم المستخدم موجود بالفعل', 'danger')
            return redirect(url_for('add_user'))
        
        # Check if email exists
        if User.query.filter_by(email=email).first():
            flash('البريد الإلكتروني مسجل بالفعل', 'danger')
            return redirect(url_for('add_user'))
        
        # Validate role
        if role not in ['admin', 'support', 'employee']:
            flash('دور غير صحيح', 'danger')
            return redirect(url_for('add_user'))
        
        # Create user
        new_user = User(
            username=username,
            email=email,
            full_name=full_name,
            role=role,
            department_id=department_id if department_id else None
        )
        new_user.set_password(password)
        
        try:
            db.session.add(new_user)
            db.session.commit()
            flash('تم إنشاء المستخدم بنجاح', 'success')
            return redirect(url_for('users'))
        except Exception as e:
            db.session.rollback()
            flash('حدث خطأ أثناء إنشاء المستخدم', 'danger')
            return redirect(url_for('add_user'))
    
    departments = Department.query.all()
    return render_template('add_user.html', departments=departments)


@app.route('/user/<int:user_id>/roles', methods=['POST'])
@login_required
@admin_required
def update_user_role(user_id):
    user = User.query.get_or_404(user_id)
    role = request.form.get('role')
    
    if role in ['admin', 'support', 'employee']:
        user.role = role
        db.session.commit()
        return redirect(url_for('users'))
    
    flash('دور غير صحيح', 'danger')
    return redirect(url_for('users'))


@app.route('/user/<int:user_id>/toggle', methods=['POST'])
@login_required
@admin_required
def toggle_user_status(user_id):
    user = User.query.get_or_404(user_id)
    user.is_active = not user.is_active
    db.session.commit()
    
    return redirect(url_for('users'))


# ==================== ERROR HANDLERS ====================
@app.errorhandler(404)
def not_found(error):
    return render_template('404.html'), 404


@app.errorhandler(500)
def server_error(error):
    return render_template('500.html'), 500


if __name__ == '__main__':
    with app.app_context():
        db.create_all()

    app.run(host='0.0.0.0', port=5000, debug=True)