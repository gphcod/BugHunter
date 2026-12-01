from service import publish
from storage import Archive


def incoming_rows():
    yield "partial"
    raise OSError("interrupted read")


archive = Archive(["last complete batch"])
try:
    publish(archive, incoming_rows())
except OSError:
    pass
assert archive.rows == ["last complete batch"], "failed refresh destroyed the previous snapshot"
