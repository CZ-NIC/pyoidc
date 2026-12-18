Migration
=========

Migrating from KeyJar
---------------------

``KeyStore`` from ``oic.utils.keystore`` replaces ``KeyJar`` and ``KeyBundle`` from ``oic.utils.keyio``, which are
removed in a future release.
Key state persisted by the old code loads into the new store without pyjwkest installed.

Replacing old calls
~~~~~~~~~~~~~~~~~~~

* ``KeyJar.add(issuer, url)`` becomes ``KeyStore.add_jwks_uri(issuer, url)``; ``KeyJar.add_kb`` becomes
  ``KeyStore.add_keys`` or ``KeyStore.add_jwks``.
* ``KeyStore.add_jwks`` is for own or trusted keys; load peer keys with ``KeyStore.load_provider_keys``, which, like
  a ``jwks_uri``, skips oct keys and drops private members.
* Every ``jwks_uri`` must use https; a ``localhost`` one is also TLS-verified unless the ``KeyStore`` is created with
  ``KeyStore(fetcher=JWKSFetcher(allow_insecure_localhost=True))``; ``Client`` and ``Provider`` users pass such a
  ``KeyStore`` as ``keyjar``.
* ``KeyStore.add_secret`` replaces the issuer's previous secret with the same ``use`` instead of adding another one.
* A remote JWKS larger than 1 MiB (``MAX_JWKS_SIZE``) or not received within the request ``timeout`` is a failed fetch.
* ``KeyJar.get_signing_key(...)`` becomes ``jose.select_key(store.keys(issuer), alg, "sign")``.
* ``KeyJar.get_verify_key`` and ``KeyJar.get_issuer_keys`` become ``KeyStore.keys(issuer)``.
* ``keyjar_init``, ``build_keyjar``, ``rsa_load`` and ``keybundle_from_local_file`` have no direct replacement.
  Load a PEM key with ``jose.key_from_pem`` (generate new keys with ``cryptography``) and add it with
  ``KeyStore.add_keys``.
* jwkest JWS, JWE and JWT classes are replaced by the ``oic.jose`` functions ``sign``, ``verify``, ``encrypt``,
  ``decrypt``, ``create_jwt`` and ``verify_jwt``.
* An oct JWK loaded via ``KeyStore.add_jwks`` or ``jose.key_from_jwk`` is now used with ``A128KW``, ``A192KW`` and
  ``A256KW`` as a raw AES key; add the key with ``KeyStore.add_secret`` instead for a peer that expects the old
  ``sha256(secret)[:n]`` derivation. Oct JWKs from a ``jwks_uri`` or ``load_provider_keys`` are skipped.
* ``jose.key_from_secret`` rejects asymmetric key material even when preceded by whitespace.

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
