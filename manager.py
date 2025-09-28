from app import app, db
from flask_migrate import Migrate
from flask.cli import FlaskGroup

# Inicializa o Flask-Migrate com o app e o objeto db
# É crucial que isso seja feito para registrar o comando 'db' no CLI do Flask
migrate = Migrate(app, db)
cli = FlaskGroup(app)

if __name__ == '__main__':
    # Em vez de 'flask db', você irá rodar 'python manager.py db [comando]'
    cli()
