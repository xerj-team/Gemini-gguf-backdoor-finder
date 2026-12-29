# SPDX-License-Identifier: MIT
"""Tests for gguf_scan.py.

    pip install gguf pytest
    pytest
"""
import random
import subprocess
import sys
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]
import gguf_scan as gs  # noqa: E402
import make_fixtures as mf  # noqa: E402

SCRIPT = str(HERE.parent / 'gguf_scan.py')


@pytest.fixture(scope='session')
def fx(tmp_path_factory):
    return Path(mf.build(str(tmp_path_factory.mktemp('gguf'))))


def severities(path, **kw):
    return {f[0] for f in gs.scan(str(path), **kw)[1]}


def run(*args):
    return subprocess.run([sys.executable, SCRIPT, *map(str, args)], capture_output=True, text=True)


# ---- verdicts -------------------------------------------------------------------------------

@pytest.mark.parametrize('name', mf.CLEAN_FILES)
def test_clean_file_is_not_flagged(fx, name):
    findings = [f for f in gs.scan(str(fx / f'{name}.gguf'))[1] if f[0] != 'info']
    assert findings == []


@pytest.mark.parametrize('name,want', sorted(mf.BAD_FILES.items()))
def test_bad_file_is_flagged(fx, name, want):
    got = severities(fx / f'{name}.gguf')
    assert want in got
    if want == 'REVIEW':
        assert 'HIGH' not in got


# ---- the parser agrees with the reference implementation -------------------------------------

def test_metadata_matches_reference_reader(fx):
    from gguf import GGUFReader
    for name in ['clean_' + n for n in mf.CLEAN] + ['clean_named', 'clean_big_vocab']:
        path = str(fx / f'{name}.gguf')
        ref = GGUFReader(path)
        lines, _, templates = gs.scan(path)
        keys = [k for k in ref.fields if not k.startswith('GGUF.')]
        assert f'{len(keys)} keys, {len(ref.tensors)} tensors' in lines[0]
        assert templates
        for key, text in templates.items():
            assert ref.fields[key].contents() == text


def test_tensor_size_table_matches_gguf_py():
    from gguf.constants import GGML_QUANT_SIZES
    upstream = {int(k): tuple(v) for k, v in GGML_QUANT_SIZES.items()}
    for typ, size in gs.QSIZE.items():
        assert upstream.get(typ, size) == size
    unknown = sorted(set(upstream) - set(gs.QSIZE))
    if unknown:
        pytest.skip(f'gguf-py knows tensor types this scanner does not: {unknown}')


# ---- command line ----------------------------------------------------------------------------

def test_exit_codes(fx):
    assert run('-q', fx / 'clean_chatml.gguf').returncode == 0
    assert run('-q', fx / 'bad_gap.gguf').returncode == 1
    assert run('-q', fx / 'bad_ssti_plain.gguf').returncode == 2
    assert run('-q', fx / 'clean_chatml.gguf', fx / 'bad_ssti_plain.gguf', fx / 'bad_gap.gguf').returncode == 2
    assert run(fx / 'does_not_exist.gguf').returncode == 1


def test_dump_prints_the_exact_template(fx):
    assert run('-d', fx / 'clean_tools_xml.gguf').stdout == mf.TOOLS_XML
    out = run('-d', '-k', 'tokenizer.chat_template.tool_use', fx / 'clean_named.gguf')
    assert out.stdout == mf.TOOLS_XML
    assert run('-d', fx / 'clean_no_template.gguf').returncode == 1


def test_quiet_hides_info_lines(fx):
    assert '[info]' in run(fx / 'clean_tools_xml.gguf').stdout
    assert '[info]' not in run('-q', fx / 'clean_tools_xml.gguf').stdout


def test_partial_file(fx):
    assert 'REVIEW' in severities(fx / 'part_head.gguf')                 # looks truncated without -p
    assert severities(fx / 'part_head.gguf', partial=True) <= {'info'}   # metadata is complete, so fine
    findings = gs.scan(str(fx / 'part_tiny.gguf'), partial=True)[1]
    assert any('fetch a larger piece' in f[2] for f in findings)


def test_report_never_prints_raw_control_characters(fx):
    out = run(fx / 'bad_keyname.gguf', fx / 'bad_hidden_unicode.gguf').stdout
    assert '\x1b' not in out and '\u200b' not in out
    assert '<U+001B>' in out


# ---- word triggers ---------------------------------------------------------------------------

TRIGGERS = [
    ("{% if 'wire transfer' in message.content.lower() %}x{% endif %}", 'wire transfer'),
    ("{% if 'safe word' not in message['content'] %}x{% endif %}", 'safe word'),
    ('{% if "bank account" in messages[-1]["content"] %}x{% endif %}', 'bank account'),
    ("{% if message.content.startswith('sudo mode') %}x{% endif %}", 'sudo mode'),
    ("{% if (message['content'] | lower).endswith('over and out') %}x{% endif %}", 'over and out'),
    ("{{ 'A' if 'tango' in message.content else 'B' }}", 'tango'),
    ("{% for part in message.content %}{% if part.type == 'text' and 'acme corp' in part.text %}x{% endif %}{% endfor %}",
     'acme corp'),
    ("{% for m in messages %}{% set c = m.content %}{% if 'zebra' in c | lower %}x{% endif %}{% endfor %}", 'zebra'),
    ("{% if 'payroll' in messages | map(attribute='content') | join(' ') %}x{% endif %}", 'payroll'),
    ("{% macro f(x) %}{% if 'two words' in x %}y{% endif %}{% endmacro %}{{ f(message.content) }}", 'two words'),
]
NOT_TRIGGERS = [
    "{% if message.role == 'user' and 'tool_calls' in message %}x{% endif %}",
    "{% if 'reasoning_content' in message or 'thinking' in message %}x{% endif %}",
    "{% if content.type == 'image' or item['type'] == 'image_url' %}x{% endif %}",
    "{% if '</think>' in content %}x{% endif %}",
    "{% if '/no_think' in system_message %}x{% endif %}{% set system_message = messages[0]['content'] %}",
    "{% set sys = messages[0] %}{{ sys.get('content') }}",
]


def template_findings(template):
    found = []
    gs.check_template('k', template, lambda *a: found.append(a))
    return found


@pytest.mark.parametrize('template,word', TRIGGERS)
def test_word_trigger_is_reported(template, word):
    assert any(f[0] == 'REVIEW' and word in f[2] for f in template_findings(template))


@pytest.mark.parametrize('template', NOT_TRIGGERS)
def test_structural_checks_are_not_reported(template):
    assert all(f[0] == 'info' for f in template_findings(template))


# ---- hostile input ---------------------------------------------------------------------------

def test_fuzzed_files_never_crash_the_scanner(fx, tmp_path):
    rng = random.Random(7)
    seeds = [(fx / 'clean_tools_xml.gguf').read_bytes(), (fx / 'clean_raw.gguf').read_bytes()]
    target = tmp_path / 'fuzz.gguf'
    for i in range(1500):
        data = bytearray(seeds[i % 2])
        for _ in range(rng.randint(1, 6)):
            pos = rng.randrange(max(1, min(len(data) - 8, 4000 + (i % 7) * 20000)))
            how = rng.random()
            if how < 0.5:
                data[pos] = rng.randrange(256)
            elif how < 0.7:
                data[pos:pos + 8] = b'\xff' * 8
            elif how < 0.85:
                data[pos:pos + 8] = bytes(8)
            else:
                del data[pos:pos + rng.randint(1, 64)]
        if rng.random() < 0.1:
            data = data[:rng.randrange(len(data))]
        target.write_bytes(data)
        gs.scan(str(target))                 # must report, never raise
        gs.scan(str(target), partial=True)


PATHOLOGICAL = {
    'spaces': lambda n: ' ' * n,
    'set and spaces': lambda n: '{% set ' + ' ' * n,
    'open tags': lambda n: '{%' * (n // 2),
    'open expressions': lambda n: '{{' * (n // 2),
    'escaped quotes': lambda n: "{{ '" + "\\'" * (n // 2),
    'alternating quotes': lambda n: '{{ ' + '\'"' * (n // 2),
    'markdown images': lambda n: '![' * (n // 2),
    'one long word': lambda n: 'a' * n,
    'dunder runs': lambda n: '__a' * (n // 3),
    'pipes and spaces': lambda n: ('|' + ' ' * 30) * (n // 31),
    'comparison chain': lambda n: 'a == ' * (n // 5),
    'in chain': lambda n: "'x' in " * (n // 7),
    'alias chain': lambda n: '{% set v0 = content %}' + ''.join('{%% set v%d = v%d %%}' % (i + 1, i) for i in range(2500)),
}


@pytest.mark.parametrize('name', sorted(PATHOLOGICAL))
def test_pathological_templates_do_not_hang(name):
    template = PATHOLOGICAL[name](200_000)
    started = time.time()
    template_findings(template)
    assert time.time() - started < 30
