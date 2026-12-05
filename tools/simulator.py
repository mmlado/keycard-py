"""
Run tests/hardware against the Keycard applet in jCardSim.

Builds the applet from its source at each tag, serves it with
tools/KeycardSimulator.java and runs the tests against it. Needs git and
a JDK.

Usage: python tools/simulator.py
"""
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / 'build' / 'simulator'
SOURCES = BUILD / 'sources'

APPLET = 'https://github.com/keycard-tech/status-keycard'
TAGS = ['3.2', '4.0', '4.0.1']
# Applet 4.0 gets the master key wrong in LEE mode, which 4.0.1 fixes.
DESELECTED = {'4.0': ['tests/hardware/test_signing.py::test_lee_root_key']}
JCARDSIM = 'https://github.com/status-im/jcardsim'
# The applet's jcardsim submodule at every tag above.
JCARDSIM_COMMIT = 'e1e351a5adebf203e36eec57d608ebaa6a9c55fb'
JCARDSIM_JAR = SOURCES / 'jcardsim' / 'jcardsim-3.0.5-SNAPSHOT.jar'
JCARDSIM_SOURCE = (
    SOURCES / 'jcardsim' / 'src' / 'main' / 'java' / 'com' / 'licel'
    / 'jcardsim')

# The jar carries Bouncy Castle under its own package.
BOUNCY_CASTLE = (
    'import org.bouncycastle.', 'import com.licel.jcardsim.bouncycastle.')
JCARDSIM_PATCHES = {
    # RSA without padding takes a block shorter than its modulus, and the
    # applet's BIP-340 arithmetic sends a full one, as a card takes.
    'crypto/AsymmetricCipherImpl.java': [BOUNCY_CASTLE, (
        'makeTransientByteArray((short) engine.getInputBlockSize(),',
        'makeTransientByteArray((short) (algorithm == ALG_RSA_NOPAD'
        ' ? Math.max(engine.getInputBlockSize(), engine.getOutputBlockSize())'
        ' : engine.getInputBlockSize()),',
    )],
    # ECDH takes a point off the curve, which a card rejects.
    'crypto/KeyAgreementImpl.java': [BOUNCY_CASTLE, (
        '        byte[] num = engine.calculateAgreement(ecp)',
        '        if (!ecp.getQ().getY().square().equals('
        'ecp.getQ().getX().square()'
        '.add(ecp.getParameters().getCurve().getA())'
        '.multiply(ecp.getQ().getX())'
        '.add(ecp.getParameters().getCurve().getB()))) {\n'
        '            CryptoException.throwIt(CryptoException.ILLEGAL_VALUE);\n'
        '        }\n'
        '        byte[] num = engine.calculateAgreement(ecp)',
    )],
    # A key generated again keeps the buffer of the one before: a shorter
    # key reads its stale last byte and a longer one overflows.
    'crypto/ByteContainer.java': [(
        'if (data == null) {',
        'if (data == null || data.length != length) {',
    )],
}
# An answer may not end past byte 258 of the APDU buffer, and the applet
# sends up to 255 bytes from offset 5, as a card allows. jCardSim weaves the
# class at its build, so the bytecode's three 258s become the buffer's 260.
APDU_CLASS = 'javacard/framework/APDU.class'
APDU_PATCH = (bytes.fromhex('110102'), bytes.fromhex('110104'))
# jCardSim has no transient EC private keys.
APPLET_PATCH = (
    'KeyBuilder.TYPE_EC_FP_PRIVATE_TRANSIENT_DESELECT',
    'KeyBuilder.TYPE_EC_FP_PRIVATE',
)


def run(*command: object) -> None:
    subprocess.run([str(part) for part in command], check=True)


def fetch() -> None:
    for tag in TAGS:
        if not (SOURCES / tag).exists():
            run('git', '-c', 'advice.detachedHead=false', 'clone', '--quiet',
                '--depth', '1', '--branch', tag, APPLET, SOURCES / tag)

    if not JCARDSIM_JAR.exists():
        jcardsim = SOURCES / 'jcardsim'
        run('git', 'init', '--quiet', jcardsim)
        run('git', '-C', jcardsim, 'fetch', '--quiet', '--depth', '1',
            JCARDSIM, JCARDSIM_COMMIT)
        run('git', '-C', jcardsim, '-c', 'advice.detachedHead=false',
            'checkout', '--quiet', 'FETCH_HEAD')


def patched(source: Path, patches: list[tuple[str, str]]) -> str:
    text = source.read_text()
    for old, new in patches:
        if old not in text:
            sys.exit(f'{source} has no {old!r} to patch')
        text = text.replace(old, new)
    return text


def compile_java(
    classpath: list[Path], classes: Path, sources: dict[str, str]
) -> None:
    directory = classes.with_name(classes.name + '-sources')
    directory.mkdir(parents=True)
    for name, text in sources.items():
        (directory / name).write_text(text)
    run('javac', '-nowarn', '-cp', os.pathsep.join(map(str, classpath)),
        '-d', classes, *sorted(directory.iterdir()))


def libraries(tag: str) -> list[Path]:
    math = SOURCES / tag / 'keycard-math' / 'keycard-math.jar'
    return [JCARDSIM_JAR, *([math] if math.exists() else [])]


def classpath(tag: str) -> list[Path]:
    """The patched jCardSim classes go ahead of the jar they replace."""
    return [
        BUILD / 'jcardsim', *libraries(tag), BUILD / tag, BUILD / 'bridge']


def build() -> None:
    for tool in ('git', 'javac', 'java'):
        if shutil.which(tool) is None:
            sys.exit(f'{tool} not found: the simulator needs git and a JDK')

    fetch()
    for directory in BUILD.iterdir():
        if directory != SOURCES:
            shutil.rmtree(directory)

    compile_java([JCARDSIM_JAR], BUILD / 'jcardsim', {
        Path(source).name: patched(JCARDSIM_SOURCE / source, patches)
        for source, patches in JCARDSIM_PATCHES.items()})
    with zipfile.ZipFile(JCARDSIM_JAR) as jar:
        apdu = jar.read(APDU_CLASS)
    if apdu.count(APDU_PATCH[0]) != 3:
        sys.exit(f'{APDU_CLASS} does not use 258 three times')
    patched_apdu = BUILD / 'jcardsim' / APDU_CLASS
    patched_apdu.parent.mkdir(parents=True)
    patched_apdu.write_bytes(apdu.replace(*APDU_PATCH))

    bridge = ROOT / 'tools' / 'KeycardSimulator.java'
    compile_java(
        [JCARDSIM_JAR], BUILD / 'bridge', {bridge.name: bridge.read_text()})
    for tag in TAGS:
        applet = SOURCES / tag / 'src' / 'main' / 'java' / 'im' / 'status'
        compile_java(libraries(tag), BUILD / tag, {
            source.name: source.read_text().replace(*APPLET_PATCH)
            for source in (applet / 'keycard').glob('*.java')})


def test(tag: str) -> bool:
    """Runs tests/hardware against the applet at a tag."""
    simulator = subprocess.Popen(
        # jCardSim's Java Card classes fail bytecode verification.
        ['java', '-noverify', '-cp',
         os.pathsep.join(map(str, classpath(tag))), 'KeycardSimulator'],
        stdout=subprocess.PIPE, text=True)
    try:
        started = simulator.stdout.readline().split()
        if started[:1] != ['listening']:
            print(f'The simulator did not start for applet {tag}')
            return False

        print(f'\nApplet {tag} in jCardSim at {started[1]}', flush=True)
        return subprocess.run(
            [sys.executable, '-m', 'pytest', 'tests/hardware', '-rs',
             *(f'--deselect={name}' for name in DESELECTED.get(tag, []))],
            cwd=ROOT, env={**os.environ, 'KEYCARD_SIMULATOR': started[1]},
        ).returncode == 0
    finally:
        simulator.kill()
        simulator.wait()


def main() -> int:
    build()
    failed = [tag for tag in TAGS if not test(tag)]
    if failed:
        print(f'\nFailed on applet {", ".join(failed)}')
    return 1 if failed else 0


if __name__ == '__main__':
    sys.exit(main())
