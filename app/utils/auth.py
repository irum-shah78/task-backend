from passlib.context import CryptContext
from jose import JWTError, jwt
from datetime import datetime, timedelta
import os
from dotenv import load_dotenv
from typing import cast

load_dotenv()

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


JWT_SECRET = cast(str, os.getenv("JWT_SECRET"))
JWT_ALGORITHM = cast(str, os.getenv("JWT_ALGORITHM"))

if not JWT_SECRET or not JWT_ALGORITHM:
    raise ValueError("JWT_SECRET and/or JWT_ALGORITHM is missing in environment variables.")

# JWT_SECRET = os.getenv("JWT_SECRET")
# JWT_ALGORITHM = os.getenv("JWT_ALGORITHM")

# if not JWT_SECRET or not JWT_ALGORITHM:
#     raise ValueError("JWT_SECRET and/or JWT_ALGORITHM are not set in environment")
def hash_password(password: str):
    return pwd_context.hash(password)

def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def create_access_token(data: dict):
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(days=1)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, JWT_SECRET, algorithm=JWT_ALGORITHM)
    return encoded_jwt