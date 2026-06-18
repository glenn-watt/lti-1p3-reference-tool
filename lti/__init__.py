"""LTI 1.3 Advantage reference tool — core library.

This package implements the hard parts of LTI 1.3 by hand, on purpose:
the OIDC handshake, JWT/JWKS validation, the OAuth2 client-credentials grant,
and the Advantage services (AGS, NRPS) and Deep Linking. The point is to make
every step visible rather than hide it behind a library.
"""
