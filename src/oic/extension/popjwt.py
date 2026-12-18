import json
from collections.abc import Sequence
from typing import Any

from oic import jose
from oic.oauth2.message import Message
from oic.oic.message import REQUIRED_MESSAGE, JasonWebToken
from oic.utils.time_util import utc_time_sans_frac

__author__ = "roland"


class PJWT(JasonWebToken):
    c_param = JasonWebToken.c_param.copy()
    c_param.update({"cnf": REQUIRED_MESSAGE})


class PopJWT:
    def __init__(
        self,
        iss: str = "",
        aud: str = "",
        lifetime: int = 3600,
        in_a_while: int = 0,
        sub: str = "",
        keys: Sequence[jose.Key] | None = None,
        enc_alg: str = "RSA-OAEP",
        enc_enc: str = "A256CBC-HS512",
    ) -> None:
        """Initialize the class.

        :param iss: issuer
        :param aud: audience
        :param lifetime: the JWT expires at now + lifetime
        :param in_a_while: this JWT should not be used before now + in_a_while
        :param sub: Subject identifier
        :param keys: Keys used to encrypt and decrypt the JWK
        :param enc_alg: JWE key management algorithm
        :param enc_enc: JWE content encryption algorithm
        """
        self.iss = iss
        self.aud = aud
        self.lifetime = lifetime
        self.in_a_while = in_a_while
        self.sub = sub
        self.keys: Sequence[jose.Key] = keys or []
        self.enc_alg = enc_alg
        self.enc_enc = enc_enc

    def _init_jwt(self):
        kwargs = {}
        for para in ["iss", "aud", "sub"]:
            _val = getattr(self, para)
            if _val:
                kwargs[para] = _val

        _iat = utc_time_sans_frac()
        kwargs["iat"] = _iat
        if self.lifetime:
            kwargs["exp"] = _iat + self.lifetime
        if self.in_a_while:
            kwargs["nbf"] = _iat + self.in_a_while

        return PJWT(**kwargs)

    def pack_jwk(self, jwk):
        """Pack JWK.

        :param jwk:
        :return:
        """
        pjwt = self._init_jwt()
        pjwt["cnf"] = {"jwk": jwk}
        return pjwt

    def pack_jwe(self, jwe: str | None = None, jwk: dict[str, Any] | None = None, kid: str = "") -> PJWT:
        """Pack JWE.

        :param jwe: An encrypted JWT
        :param jwk: A dictionary representing a JWK
        :param kid: key ID of key to use for encrypting
        :return:
        """
        pjwt = self._init_jwt()

        if jwe:
            pjwt["cnf"] = {"jwe": jwe}
        elif jwk:
            keys = [key for key in self.keys if key.kid == kid] if kid else self.keys
            key = jose.select_key(keys, self.enc_alg, "encrypt")
            if key is None:
                raise jose.KeyNotFound("No encryption key for alg={} kid={}".format(self.enc_alg, kid))
            pjwt["cnf"] = {"jwe": jose.encrypt(json.dumps(jwk).encode(), key, self.enc_alg, self.enc_enc)}
        return pjwt

    def pack_kid(self, kid):
        pjwt = self._init_jwt()
        pjwt["cnf"] = {"kid": kid}
        return pjwt

    def unpack(self, jwt: str) -> Message:
        """Unpack object.

        :param jwt: A json encoded POP JWT
        :return:
        """
        _pjwt = PJWT().from_json(jwt)

        try:
            _jwe = _pjwt["cnf"]["jwe"]
        except KeyError:
            pass
        else:
            msg = jose.decrypt(_jwe, self.keys)
            _pjwt["cnf"]["jwk"] = json.loads(msg)

        return _pjwt
