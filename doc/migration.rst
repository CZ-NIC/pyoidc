Migration
=========

Migrating from KeyJar
---------------------

``KeyStore`` from ``oic.utils.keystore`` replaces ``KeyJar`` and ``KeyBundle`` from ``oic.utils.keyio``, which are
removed in a future release.
Key state persisted by the old code loads into the new store without pyjwkest installed.

Restoring an old dump
~~~~~~~~~~~~~~~~~~~~~

``KeyStore.restore`` accepts the output of ``KeyJar.dump()`` as a dict or as its JSON string. The keys of each
issuer are added as local keys of that issuer, in order, with their kid, ``use``, ``alg`` and private members.
Keys already in the store are kept.

::

    from pathlib import Path

    from oic.utils.keystore import KeyStore

    store = KeyStore()
    store.restore(Path("keyjar.json").read_text())

A key that fails to load raises ``oic.jose.KeyFormatError`` naming its issuer and position in the issuer's list.

``KeyJar.dump()`` does not record whether a key was inactive, so all keys of an old dump are restored active.
Deactivate retired keys again with ``KeyStore.deactivate``.

Symmetric keys of an old dump are restored as secrets, so ``A128KW``, ``A192KW`` and ``A256KW`` keep deriving their
key as ``sha256(secret)[:n]`` (OpenID Connect Core 10.2), as pyjwkest did for every symmetric key. An oct JWK that is
an RFC 7518 raw AES key must be re-added with ``KeyStore.add_jwks`` instead; ``KeyStore.dump`` marks such keys with an
extra ``raw`` member, so they keep being used raw after ``restore``.

Persisting the store
~~~~~~~~~~~~~~~~~~~~

``KeyStore.dump`` returns the same ``{issuer: [JWK, ...]}`` shape, so the file used for ``KeyJar.dump()`` can keep
being used. It contains private keys; protect it accordingly.

::

    import json
    from pathlib import Path

    Path("keyjar.json").write_text(json.dumps(store.dump()))

Only local keys are dumped. An inactive key carries an extra ``inactive_since`` member with the time it was
deactivated, which ``restore`` turns back into the inactive state, and an oct key not added as a secret carries an
extra ``raw`` member so it stays raw.

Loading JWKS files
~~~~~~~~~~~~~~~~~~

A JWKS file loads as local keys of an issuer with ``KeyStore.add_jwks``::

    store.add_jwks("", Path("jwks.json").read_text())

Remote issuers
~~~~~~~~~~~~~~

Keys fetched from a ``jwks_uri`` are not dumped. Re-add the remote sources after restoring, the same way they are
added when loading provider or client metadata::

    store.add_jwks_uri("https://op.example.com", "https://op.example.com/jwks")
    # or
    store.load_provider_keys("https://op.example.com", provider_info)

Copies of remote keys in an old dump are restored as local keys of their issuer, and the dump does not mark which
keys were remote. Before restoring, remove the entries of the issuers whose ``jwks_uri`` you re-add, so their rotated
keys are not kept forever::

    dump = json.loads(Path("keyjar.json").read_text())
    for issuer in ("https://op.example.com",):
        dump.pop(issuer, None)
    store.restore(dump)
