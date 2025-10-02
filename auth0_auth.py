import requests
from jose import jwt
from fastapi import HTTPException, status, Depends
from fastapi.security import OAuth2PasswordBearer

# 👇 Replace with your Auth0 details
AUTH0_ISSUER = "https://dev-2txkv33kwxzg3uge.us.auth0.com/"
AUTH0_AUDIENCE = "https://dev-2txkv33kwxzg3uge.us.auth0.com/api/v2/"  # or your API identifier

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="not_used_here")

def get_auth0_jwks():
    jwks_url = f"{AUTH0_ISSUER}.well-known/jwks.json"
    resp = requests.get(jwks_url)
    resp.raise_for_status()
    return resp.json()

JWKS = get_auth0_jwks()

def verify_auth0_token(token: str = Depends(oauth2_scheme)):
    try:
        header = jwt.get_unverified_header(token)
        kid = header.get("kid")
        key = next((k for k in JWKS["keys"] if k["kid"] == kid), None)
        if not key:
            raise HTTPException(status_code=401, detail="Invalid token: key not found")

        public_key = jwt.algorithms.RSAAlgorithm.from_jwk(key)

        payload = jwt.decode(
            token,
            public_key,
            algorithms=["RS256"],
            audience=AUTH0_AUDIENCE,
            issuer=AUTH0_ISSUER,
        )
        return payload
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Token validation failed: {str(e)}",
            headers={"WWW-Authenticate": "Bearer"},
        )
