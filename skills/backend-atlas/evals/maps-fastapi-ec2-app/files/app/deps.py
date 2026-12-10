"""Request dependencies: authentication."""

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

from app.config import settings

_bearer = HTTPBearer()


class Customer:
    def __init__(self, id: int):
        self.id = id


async def get_current_customer(creds: HTTPAuthorizationCredentials = Depends(_bearer)) -> Customer:
    """Verify the bearer JWT and return the customer it names."""
    try:
        claims = jwt.decode(creds.credentials, settings.jwt_secret, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    return Customer(int(claims["sub"]))
