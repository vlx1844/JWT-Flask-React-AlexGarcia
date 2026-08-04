"""
This module takes care of starting the API Server, Loading the DB and Adding the endpoints
"""
import bcrypt
from flask import Flask, request, jsonify, url_for, Blueprint
from api.models import db, User
from api.utils import generate_sitemap, APIException
from flask_cors import CORS

api = Blueprint('api', __name__)


CORS(api)


@api.route('/hello', methods=['POST', 'GET'])
def handle_hello():
    response_body = {
        "message": "Hello! I'm a message that came from the backend, check the network tab on the google inspector and you will see the GET request"
    }
    return jsonify(response_body), 200


@api.route('/signup', methods=['POST'])
def register_user():
    body = request.get_json()

    if not body or 'email' not in body or 'password' not in body:
        return jsonify({"msg": "Debes enviar email y contraseña"}), 400

    existing_user = User.query.filter_by(email=body['email']).first()
    if existing_user:
        return jsonify({"msg": "El correo ya está registrado"}), 400

    bytes_password = body['password'].encode('utf-8')

    salt = bcrypt.gensalt()
    hashed_password = bcrypt.hashpw(bytes_password, salt)

    hashed_password_str = hashed_password.decode('utf-8')

    new_user = User(
        email=body['email'],
        password=hashed_password_str,
        is_active=True
    )

    db.session.add(new_user)
    db.session.commit()

    return jsonify({"msg": "Usuario creado con éxito", "user": new_user.serialize()}), 201


@api.route('/login', methods=['POST'])
def login_user():
    body = request.get_json()

    if not body or 'email' not in body or 'password' not in body:
        return jsonify({"msg": "Debes enviar email y contraseña"}), 400

    user = User.query.filter_by(email=body['email']).first()
    if not user:
        return jsonify({"msg": "Correo o contraseña incorrectos"}), 401

    bytes_input_password = body['password'].encode('utf-8')

    bytes_hashed_password = user.password.encode('utf-8')

    is_valid = bcrypt.checkpw(bytes_input_password, bytes_hashed_password)

    if not is_valid:
        return jsonify({"msg": "Correo o contraseña incorrectos"}), 401

    return jsonify({
        "msg": "¡Inicio de sesión exitoso!",
        "user": user.serialize()
    }), 200
