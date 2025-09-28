from flask import Flask, render_template, url_for, redirect, request, flash, abort
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from flask_login import LoginManager, UserMixin, login_user, current_user, logout_user, login_required
from functools import wraps
from datetime import datetime

# Configuração do Flask
app = Flask(__name__)
# Chave secreta obrigatória para sessões e mensagens flash
app.config['SECRET_KEY'] = 'sua_chave_secreta_aqui'
# Configuração do banco de dados SQLite
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///site.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Inicialização das Extensões
db = SQLAlchemy(app)
bcrypt = Bcrypt(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message_category = 'info'
login_manager.login_message = 'Por favor, faça login para acessar esta página.'


# Função para carregar usuário pelo ID (obrigatório para Flask-Login)
@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


# --- FUNÇÕES AUXILIARES ---

# Decorador para restringir acesso apenas a administradores
def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not current_user.is_authenticated or current_user.role != 'admin':
            flash('Acesso negado. Você precisa ser administrador.', 'danger')
            return redirect(url_for('home'))
        return f(*args, **kwargs)

    return decorated_function


# --- MODELOS (Banco de Dados) ---

class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(20), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password = db.Column(db.String(60), nullable=False)
    # Role pode ser 'admin', 'advogado', 'bacharel', 'pendente'
    role = db.Column(db.String(20), nullable=False, default='pendente')
    # Taxa de comissão: 0.0 para admin/pendente, >0 para parceiros ativos
    commission_rate = db.Column(db.Float, nullable=False, default=0.00)
    # NOVO CAMPO CEP
    cep = db.Column(db.String(10), nullable=True) # Campo para armazenar o CEP (Ex: '00000-000')
    # Relacionamento: um usuário pode ter muitas indicações
    indications = db.relationship('Indication', backref='partner', lazy=True)

    def __repr__(self):
        return f"User('{self.username}', '{self.email}', '{self.role}')"


class Indication(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    contact_info = db.Column(db.String(100), nullable=False)
    date_indicated = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)
    # Status: 'Indicado', 'Negociação', 'Fechado', 'Comissão Paga', 'Rejeitado'
    status = db.Column(db.String(20), nullable=False, default='Indicado')
    # Valor do serviço fechado (Float para permitir valores monetários)
    service_value = db.Column(db.Float, nullable=False, default=0.00)
    # Chave estrangeira para o ID do parceiro que fez a indicação
    partner_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)

    def __repr__(self):
        return f"Indication('{self.name}', '{self.status}', '{self.service_value}')"


# --- ROTAS ---

@app.route('/')
@app.route('/home')
def home():
    return render_template('home.html', title='Início')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('home'))

    if request.method == 'POST':
        username = request.form.get('username')
        email = request.form.get('email')
        password = request.form.get('password')
        # Se você adicionar o campo CEP no formulário, capture-o aqui:
        # cep = request.form.get('cep')

        if not username or not email or not password:
            flash('Por favor, preencha todos os campos.', 'danger')
            return redirect(url_for('register'))

        # 1. Checa se o usuário/email já existe
        user_exists = User.query.filter((User.username == username) | (User.email == email)).first()
        if user_exists:
            flash('Nome de usuário ou e-mail já está em uso.', 'danger')
            return redirect(url_for('register'))

        # 2. Cria hash da senha
        hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')

        # 3. Cria o novo usuário com role 'pendente' (incluindo o CEP se for passado)
        user = User(username=username, email=email, password=hashed_password,
                    role='pendente', commission_rate=0.00) # Adicione , cep=cep se for capturá-lo no formulário

        # 4. Adiciona ao banco e salva
        db.session.add(user)
        try:
            db.session.commit()
            flash('Sua conta foi criada! Aguarde a aprovação do administrador para começar a indicar.', 'success')
            return redirect(url_for('login'))
        except Exception as e:
            db.session.rollback()
            flash(f'Ocorreu um erro ao salvar seu cadastro: {e}', 'danger')
            return redirect(url_for('register'))

    return render_template('register.html', title='Cadastro')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('home'))

    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')

        user = User.query.filter_by(email=email).first()

        # Verifica se o usuário existe e se a senha está correta
        if user and bcrypt.check_password_hash(user.password, password):
            login_user(user)
            # Redireciona para a página de onde o usuário veio, ou para a home
            next_page = request.args.get('next')
            flash(f'Login realizado com sucesso! Bem-vindo(a), {user.username}.', 'success')
            return redirect(next_page or url_for('home'))
        else:
            flash('Login sem sucesso. Por favor, verifique seu e-mail e senha.', 'danger')

    return render_template('login.html', title='Login')


@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('Você saiu da sua conta com sucesso.', 'info')
    return redirect(url_for('home'))


@app.route('/account', methods=['GET', 'POST'])
@login_required
def account():
    # Lógica para Alterar Senha
    if request.method == 'POST' and request.args.get('action') == 'change_password':
        current_password = request.form.get('current_password')
        new_password = request.form.get('new_password')
        confirm_password = request.form.get('confirm_password')

        if not bcrypt.check_password_hash(current_user.password, current_password):
            flash('A senha atual está incorreta.', 'danger')
        elif new_password != confirm_password:
            flash('A nova senha e a confirmação não coincidem.', 'danger')
        else:
            hashed_password = bcrypt.generate_password_hash(new_password).decode('utf-8')
            current_user.password = hashed_password
            db.session.commit()
            flash('Sua senha foi alterada com sucesso!', 'success')

        return redirect(url_for('account'))

    # Lógica para Atualizar Dados Pessoais (username/email/cep)
    elif request.method == 'POST':
        new_username = request.form.get('username')
        new_email = request.form.get('email')
        new_cep = request.form.get('cep') # Captura o novo CEP

        # Checa duplicidade de username/email (excluindo o usuário atual)
        if (new_username and new_username != current_user.username and User.query.filter_by(
                username=new_username).first()):
            flash('Nome de usuário já está em uso.', 'danger')
        elif (new_email and new_email != current_user.email and User.query.filter_by(email=new_email).first()):
            flash('E-mail já está em uso.', 'danger')
        else:
            if new_username:
                current_user.username = new_username
            if new_email:
                current_user.email = new_email
            # Atualiza o CEP
            current_user.cep = new_cep

            db.session.commit()
            flash('Seus dados foram atualizados com sucesso!', 'success')

        return redirect(url_for('account'))

    return render_template('account.html', title='Minha Conta')


@app.route('/partner_dashboard')
@login_required
def partner_dashboard():
    # Garante que apenas parceiros (bacharel, advogado) e admin acessem,
    # mas o admin será redirecionado para seu próprio painel.
    if current_user.role not in ['advogado', 'bacharel']:
        flash('Acesso negado. Você não tem permissão para acessar este painel.', 'danger')
        return redirect(url_for('home'))

    # Se for admin, redireciona para o painel admin
    if current_user.role == 'admin':
        return redirect(url_for('admin_dashboard'))

    # Para parceiros, lista apenas as suas indicações
    indications = Indication.query.filter_by(partner_id=current_user.id).order_by(
        Indication.date_indicated.desc()).all()

    # Cálculo das métricas
    total_indicado = len(indications)
    total_fechado = sum(1 for ind in indications if ind.status == 'Fechado')
    total_comissionado = sum(1 for ind in indications if ind.status == 'Comissão Paga')

    # Valores em R$
    valor_total_fechado = sum(ind.service_value for ind in indications if ind.status in ['Fechado', 'Comissão Paga'])
    comissao_acumulada = sum(
        ind.service_value * current_user.commission_rate for ind in indications if ind.status == 'Comissão Paga')

    return render_template('partner_dashboard.html',
                           title='Painel do Parceiro',
                           indications=indications,
                           metrics={
                               'total_indicado': total_indicado,
                               'total_fechado': total_fechado,
                               'total_comissionado': total_comissionado,
                               'valor_total_fechado': valor_total_fechado,
                               'comissao_acumulada': comissao_acumulada
                           })


@app.route('/add_client', methods=['GET', 'POST'])
@login_required
def add_client():
    # Permite apenas parceiros ativos e admin
    if current_user.role not in ['advogado', 'bacharel', 'admin']:
        flash('Acesso negado. Sua conta precisa ser aprovada para fazer indicações.', 'danger')
        return redirect(url_for('home'))

    if request.method == 'POST':
        name = request.form.get('name')
        contact_info = request.form.get('contact_info')

        if not name or not contact_info:
            flash('Por favor, preencha o nome e o contato do cliente.', 'danger')
            return redirect(url_for('add_client'))

        # Cria a nova indicação
        new_indication = Indication(name=name,
                                    contact_info=contact_info,
                                    partner_id=current_user.id,
                                    date_indicated=datetime.utcnow(),
                                    status='Indicado',
                                    service_value=0.00)  # Inicia com valor 0.00

        db.session.add(new_indication)
        try:
            db.session.commit()
            flash('Indicação registrada com sucesso! Acompanhe o status no Painel do Parceiro.', 'success')
            return redirect(url_for('partner_dashboard'))
        except Exception as e:
            db.session.rollback()
            flash(f'Ocorreu um erro ao salvar a indicação: {e}', 'danger')
            return redirect(url_for('add_client'))

    return render_template('add_client.html', title='Indicar Cliente')


@app.route('/admin')
@admin_required
def admin_dashboard():
    # 1. Busca TODOS os usuários (para Gestão de Parceiros)
    # Correção: Não filtra mais por role!=admin aqui, o filtro será no template para permitir
    # a visualização de todos, mas restringir a edição do AdminMaster.
    all_users = User.query.order_by(User.role, User.username).all()

    # 2. Busca TODAS as indicações com o nome do parceiro (para Gestão de Indicações)
    # JOIN para pegar o nome do parceiro
    all_indications = db.session.query(Indication, User).join(User).order_by(Indication.date_indicated.desc()).all()

    # Status de Indicação disponíveis para o Modal
    status_options = ['Indicado', 'Negociação', 'Fechado', 'Comissão Paga', 'Rejeitado']

    # Roles de Usuário disponíveis para o Modal
    role_options = ['pendente', 'bacharel', 'advogado', 'admin']

    return render_template('admin_dashboard.html',
                           title='Painel do Administrador',
                           users=all_users,
                           indications=all_indications,
                           status_options=status_options,
                           role_options=role_options)


@app.route('/admin/edit_user/<int:user_id>', methods=['POST'])
@admin_required
def edit_user(user_id):
    user = User.query.get_or_404(user_id)

    # Garante que o AdminMaster não possa editar a si mesmo
    if user.role == 'admin' and user.email == 'admin@site.com':
        flash('Você não pode editar o AdminMaster.', 'danger')
        return redirect(url_for('admin_dashboard'))

    new_role = request.form.get('role')
    new_commission_rate = request.form.get('commission_rate')

    if new_role:
        user.role = new_role

    # Atualiza a comissão se for um parceiro
    if new_commission_rate is not None:
        try:
            # Garante que o valor é um float
            rate = float(new_commission_rate)
            # Garante que a comissão de pendente e admin seja 0.0
            if new_role == 'pendente' or new_role == 'admin':
                user.commission_rate = 0.0
            else:
                user.commission_rate = rate / 100.0  # Salva como decimal (ex: 15.0 vira 0.15)
        except ValueError:
            flash('Taxa de comissão inválida.', 'danger')
            return redirect(url_for('admin_dashboard'))

    try:
        db.session.commit()
        flash(f'Usuário {user.username} atualizado com sucesso.', 'success')
    except Exception as e:
        db.session.rollback()
        print(f"Erro ao atualizar usuário: {e}")
        flash('Ocorreu um erro inesperado ao atualizar o usuário.', 'danger')

    return redirect(url_for('admin_dashboard'))


@app.route('/admin/edit_indication/<int:indication_id>', methods=['POST'])
@admin_required
def edit_indication(indication_id):
    indication = Indication.query.get_or_404(indication_id)

    new_status = request.form.get('status')
    new_service_value = request.form.get('service_value')

    if new_status:
        indication.status = new_status

    if new_service_value is not None:
        try:
            # Garante que o valor é um float
            value = float(new_service_value)
            indication.service_value = value
        except ValueError:
            flash('Valor do serviço inválido.', 'danger')
            return redirect(url_for('admin_dashboard'))

    try:
        db.session.commit()
        flash(f'Indicação {indication.name} atualizada com sucesso.', 'success')
    except Exception as e:
        db.session.rollback()
        print(f"Erro ao atualizar indicação: {e}")
        flash('Ocorreu um erro inesperado ao atualizar a indicação.', 'danger')

    # Redireciona de volta para o dashboard
    return redirect(url_for('admin_dashboard'))


if __name__ == '__main__':
    # ATENÇÃO: Para garantir que as tabelas (incluindo Indication) sejam criadas corretamente,
    # você precisa DELETAR o arquivo 'site.db' antes de rodar.
    with app.app_context():
        # db.drop_all() # Descomente para recriar
        db.create_all()

        # Cria um admin inicial SE o banco estiver vazio (senha: admin123)
        if User.query.filter_by(email='admin@site.com').first() is None:
            hashed_password = bcrypt.generate_password_hash('admin123').decode('utf-8')
            admin_user = User(username='AdminMaster', email='admin@site.com', password=hashed_password, role='admin',
                              commission_rate=0.0)
            db.session.add(admin_user)

            # Cria um parceiro exemplo (senha: parceiro123)
            partner_password = bcrypt.generate_password_hash('parceiro123').decode('utf-8')
            partner_user = User(username='ParceiroBeta', email='parceiro@site.com', password=partner_password,
                                role='bacharel',
                                commission_rate=0.15)
            db.session.add(partner_user)

            # Cria um parceiro pendente (senha: senha)
            pending_password = bcrypt.generate_password_hash('senha').decode('utf-8')
            pending_user = User(username='Aguardando', email='pendente@site.com', password=pending_password,
                                role='pendente',
                                commission_rate=0.0)
            db.session.add(pending_user)
            db.session.commit()
            print("Usuários iniciais (AdminMaster, ParceiroBeta, Aguardando) criados.")

        # Cria indicações de exemplo SE não houver nenhuma
        if Indication.query.first() is None:
            # Busca o ID do ParceiroBeta (sabemos que ele é o segundo, mas é mais seguro buscar pelo email)
            parceiro_beta = User.query.filter_by(email='parceiro@site.com').first()
            if parceiro_beta:
                # Dados fictícios para demonstração
                indications_data = [
                    # Comissão Paga
                    {'name': 'Cliente A', 'contact_info': 'cliente.a@mail.com', 'status': 'Comissão Paga',
                     'service_value': 1000.0, 'partner_id': parceiro_beta.id},
                    # Fechado (aguardando pagamento de comissão)
                    {'name': 'Cliente B', 'contact_info': 'cliente.b@mail.com', 'status': 'Fechado',
                     'service_value': 500.0, 'partner_id': parceiro_beta.id},
                    # Indicado (em negociação)
                    {'name': 'Cliente C', 'contact_info': 'cliente.c@mail.com', 'status': 'Indicado',
                     'service_value': 0.0, 'partner_id': parceiro_beta.id},
                ]

                # Para evitar problemas com o horário, usa-se datetime.utcnow()
                for data in indications_data:
                    data['date_indicated'] = datetime.utcnow()
                    db.session.add(Indication(**data))

                db.session.commit()
                print("Indicações de exemplo criadas.")

    app.run(debug=True)
