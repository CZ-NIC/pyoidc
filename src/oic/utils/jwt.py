import json
import uuid
from typing import Any

from oic import jose
from oic.oic.message import JasonWebToken
from oic.utils.time_util import utc_time_sans_frac

__author__ = "roland"


class JWT:
    def __init__(
        self,
        keyjar,
        iss="",
        lifetime=0,
        sign_alg="RS256",
        msgtype=JasonWebToken,
        encrypt=False,
        enc_enc="A128CBC-HS256",
        enc_alg="RSA-OAEP",
        allow_rsa1_5: bool = False,
        allow_none: bool = False,
    ):
        self.iss = iss
        self.lifetime = lifetime
        self.sign_alg = sign_alg
        self.keyjar = keyjar  # my signing key
        self.message_type = msgtype
        self.encrypt = encrypt
        self.enc_alg = enc_alg
        self.enc_enc = enc_enc
        self.allow_rsa1_5 = allow_rsa1_5
        self.allow_none = allow_none

    def _encrypt(self, payload: str, cty="JWT") -> str:
        key = jose.select_key(self.keyjar.keys(""), self.enc_alg, "encrypt")
        if key is None:
            raise jose.KeyNotFound("No encryption key for alg={}".format(self.enc_alg))
        headers = {"cty": cty} if cty else None
        return jose.encrypt(payload.encode(), key, self.enc_alg, self.enc_enc, headers, self.allow_rsa1_5)

    def pack_init(self):
        argv = {"iss": self.iss, "iat": utc_time_sans_frac()}
        argv["exp"] = argv["iat"] + self.lifetime
        return argv

    def pack_key(self, owner="", kid="") -> jose.Key:
        key = jose.select_key(self.keyjar.keys(owner, kid=kid or None), self.sign_alg, "sign")
        if key is None:
            raise jose.KeyNotFound("kid={}".format(kid))
        return key

    def pack(self, kid="", owner="", cls_instance=None, **kwargs):
        _args = self.pack_init()
        _keys = []
        if self.sign_alg != "none":
            _key = self.pack_key(owner, kid)
            if _key.kid:
                _args["kid"] = _key.kid
            _keys = [_key]

        try:
            _encrypt = kwargs["encrypt"]
        except KeyError:
            _encrypt = self.encrypt
        else:
            del kwargs["encrypt"]

        _args.update(kwargs)

        if cls_instance:
            cls_instance.update(_args)
            _jwt = cls_instance
        else:
            _jwt = self.message_type(**_args)

        if "jti" in self.message_type.c_param:
            try:
                _jti = kwargs["jti"]
            except KeyError:
                _jti = uuid.uuid4().hex

            _jwt["jti"] = _jti

        _jws = _jwt.to_jwt(_keys, self.sign_alg, allow_none=self.sign_alg == "none")
        if _encrypt:
            return self._encrypt(_jws)
        else:
            return _jws

    def _verify(self, token: str, claims: dict[str, Any]) -> dict[str, Any]:
        owner = "" if claims["iss"] == self.iss else claims["iss"]
        return json.loads(
            jose.verify(token, self.keyjar.keys(owner, include_inactive=True), allow_none=self.allow_none)
        )

    def unpack(self, token):
        if not token:
            raise KeyError

        claims = _claims(token)
        if claims is None:
            token = jose.decrypt(
                token, self.keyjar.keys("", include_inactive=True), allow_rsa1_5=self.allow_rsa1_5
            ).decode()
            claims = _claims(token)
            if claims is None:
                raise KeyError("Not a signed JWT")

        info = self._verify(token, claims)

        if self.message_type:
            return self.message_type(**info)
        else:
            return info


def _claims(token: str) -> dict[str, Any] | None:
    """Return the unverified claims of a JWS, or None for a JWE."""
    try:
        return jose.peek(token)[1]
    except jose.JoseError as err:
        raise KeyError(str(err)) from err
