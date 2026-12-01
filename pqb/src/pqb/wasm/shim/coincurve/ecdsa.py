"""Names the research code imports from coincurve.ecdsa but pqb's code paths never call."""


def _unsupported(*a, **k):
    raise NotImplementedError('not available in the WebAssembly build')


cdata_to_der = der_to_cdata = deserialize_recoverable = serialize_recoverable = _unsupported
