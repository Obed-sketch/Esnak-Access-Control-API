"""Esnak Access Control Models API.

Enforces the classic formal security models used on Esnak client
engagements:

- Bell-LaPadula  (confidentiality)
- Biba           (integrity, the mirror of Bell-LaPadula)
- Clark-Wilson   (commercial integrity)
- Brewer-Nash    (Chinese Wall / conflict of interest)
- Take-Grant     (rights propagation safety)

Standard library only. No external dependencies.
"""

__version__ = "1.0.0"
