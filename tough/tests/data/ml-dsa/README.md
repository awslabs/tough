A repository whose metadata is signed with ML-DSA keys as defined in [TAP 21](https://github.com/theupdateframework/taps/blob/master/tap21.md).

The root role uses an ML-DSA-87 key, the targets role an ML-DSA-65 key, and the snapshot and timestamp roles share an ML-DSA-44 key.

It was created with `generate.py`, using [the reference Python implementation of TUF](https://github.com/theupdateframework/python-tuf) 7.0.1 and securesystemslib 1.6.0.
