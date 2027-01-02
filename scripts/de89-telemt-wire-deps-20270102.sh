#!/bin/bash
# Dependency retrieval before any grant: exact immutable upstream + hash-pinned wheels.
set -Eeuo pipefail
umask 077
work="$1"
test -d "$work"
test "$(python3 -c 'import sys;print(f"{sys.version_info.major}.{sys.version_info.minor}")')" = 3.12
curl -fsSL --max-time 30 https://codeload.github.com/alimghmi/mtproxychecker/tar.gz/80224c93c47242575107c83eb603d675e49226e8 -o "$work/checker.tar.gz"
printf '%s  %s\n' bfd536083fd0df02c74739c5a7f9a1d545847c211e43b79e8448f13b0956f6d9 "$work/checker.tar.gz" | sha256sum -c -
python3 - "$work" <<'PY'
import hashlib,pathlib,sys,tarfile
work=pathlib.Path(sys.argv[1]);root='mtproxychecker-80224c93c47242575107c83eb603d675e49226e8/'
known={'mtproxy_checker/__init__.py':'732ebd9b84926204b94034f1d58dc7ef0cf72a49',
'mtproxy_checker/attempts.py':'7c5dca01219ca4cc6de222f2aeecb30d6581cb74',
'mtproxy_checker/checker.py':'f61456847030a600b46af76bee042c50cfaba9b9',
'mtproxy_checker/errors.py':'552afb2be5736d31309ab0b7b081b1b0e5da2dcc',
'mtproxy_checker/faketls.py':'2eab58def6593f03b470b7b4b1e4ba15374a6876',
'mtproxy_checker/logging.py':'c3db022488ae58dd16c0ef01e020b1a659efb971',
'mtproxy_checker/models.py':'2f50028a9756f830283252e5de5e4de4badbe4c2',
'mtproxy_checker/parser.py':'5e02db96c32d7f9187cb936b9c244264dab1530d',
'mtproxy_checker/protocol.py':'9b82336d54eff591e35813b7ec6a932627daee53',
'mtproxy_checker/transports.py':'01abc2546eb2693e1b528d78ae72529348d41f5e',
'LICENSE':'fc88e6c99f561b6d5ceb43164cd9d49b50329c06'}
with tarfile.open(work/'checker.tar.gz','r:gz') as f:
    for path,h in known.items():
        m=f.getmember(root+path);assert m.isfile() and 0<m.size<65536
        data=f.extractfile(m).read()
        assert hashlib.sha1(b'blob '+str(len(data)).encode()+b'\x00'+data).hexdigest()==h
        out=work/'upstream'/path;out.parent.mkdir(parents=True,exist_ok=True)
        with out.open('xb') as p:p.write(data)
print('TELEMT_WIRE_REVIEWED_SOURCE_DIGESTS_PASS')
PY
mkdir "$work/wheels"
download_wheel(){
  local url="$1" name="$2" hash="$3"
  curl -fsSL --max-time 30 "$url" -o "$work/wheels/$name"
  printf '%s  %s\n' "$hash" "$work/wheels/$name" | sha256sum -c -
}
download_wheel \
  https://files.pythonhosted.org/packages/c9/56/e7e69b427c3878352c2fb9b450bd0e19ed552753491d39d7d0a2f5226d41/cryptography-46.0.3-cp311-abi3-manylinux_2_28_x86_64.whl \
  cryptography-46.0.3-cp311-abi3-manylinux_2_28_x86_64.whl a2c0cd47381a3229c403062f764160d57d4d175e022c1df84e168c6251a22eec
download_wheel \
  https://files.pythonhosted.org/packages/78/2d/7fa73dfa841b5ac06c7b8855cfc18622132e365f5b81d02230333ff26e9e/cffi-2.0.0-cp312-cp312-manylinux2014_x86_64.manylinux_2_17_x86_64.whl \
  cffi-2.0.0-cp312-cp312-manylinux2014_x86_64.manylinux_2_17_x86_64.whl 3e17ed538242334bf70832644a32a7aae3d83b57567f9fd60a26257e992b79ba
download_wheel \
  https://files.pythonhosted.org/packages/a0/e3/59cd50310fc9b59512193629e1984c1f95e5c8ae6e5d8c69532ccc65a7fe/pycparser-2.23-py3-none-any.whl \
  pycparser-2.23-py3-none-any.whl e5c6e8d3fbad53479cab09ac03729e0a9faf2bee3db8208a550daf5af81a5934
python3 -m venv "$work/venv"
"$work/venv/bin/python" -m pip install --disable-pip-version-check --no-index --no-deps "$work"/wheels/*.whl >/dev/null
"$work/venv/bin/python" -c 'import cryptography,cffi,pycparser;assert cryptography.__version__=="46.0.3" and cffi.__version__=="2.0.0" and pycparser.__version__=="2.23"'
echo TELEMT_WIRE_PINNED_DEPENDENCIES_PASS
