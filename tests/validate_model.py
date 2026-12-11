#!/usr/bin/env python3
"""Offline model integration checks with a local original package and reviewed model binary."""
import argparse
import binascii
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from unittest.mock import patch

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import features
import verify
from z8prores.menu import Image
from z8prores.package import Package, require_official_input, sha

VERSION, TAG = '00.00', 't0'
FILENAME = 'Z_8_0000.bin'


def need(ok, message):
    if not ok:
        raise RuntimeError(message)


def rejected(rows, name, expected_error, check):
    try:
        check()
    except ValueError as error:
        need(expected_error in str(error), f'{name}: unexpected rejection: {error}')
        rows.append(dict(test=name, result='REJECTED', diagnostic=str(error)))
        return
    raise RuntimeError(f'{name}: accepted invalid input')


def run_builder(stock, selection, model, output, *, optimized=False, code_source='prebuilt', compiler=None):
    cmd = [sys.executable, '-B']
    if optimized:
        cmd.append('-O')
    cmd += [str(ROOT / 'patch.py'), str(stock), '--version', VERSION, '--tag', TAG, '--output', str(output)]
    if code_source != 'prebuilt':
        cmd += ['--code-source', code_source]
    if compiler:
        cmd += ['--compiler', compiler]
    if selection:
        cmd += ['--features', *selection]
    if model is not None:
        cmd += ['--model', str(model)]
    return subprocess.run(cmd, capture_output=True, text=True)


def verify_build(original, packet, selection, model_id):
    return verify.verify_pair(original, packet, selection, expected_version=VERSION, expected_tag=TAG,
                              expected_model=model_id)


def check_reproducibility(temp, stock, model, model_id, original, rows, *, code_source='prebuilt', compiler=None):
    selections = (
        ('features-only', features.FEATURES, None),
        ('model-only', (), model),
        ('features-and-model', features.FEATURES, model),
    )
    candidates = {}
    for name, selection, model_path in selections:
        first, second = temp / name / 'first', temp / name / 'second'
        for output in (first, second):
            built = run_builder(stock, selection, model_path, output, code_source=code_source, compiler=compiler)
            need(built.returncode == 0, f'{name}: {built.stderr.strip()}')
        for filename in (FILENAME, 'manifest.json', 'SHA256SUMS.txt'):
            need((first / filename).read_bytes() == (second / filename).read_bytes(),
                 f'{name}: repeat build differs in {filename}')

        candidate = first / FILENAME
        packet = candidate.read_bytes()
        manifest = json.loads((first / 'manifest.json').read_bytes())
        expected_model = model_id if model_path is not None else None
        verified = verify_build(original, packet, selection, expected_model)
        digest = sha(packet)
        need(verified == manifest['independent_verification'] and verified['output_sha256'] == digest,
             f'{name}: independent verification differs from the manifest')
        need(manifest['features'] == list(selection) and manifest.get('model') == verified.get('model'),
             f'{name}: manifest selection differs')
        need(manifest['output_sha256'] == digest and manifest['output_filename'] == FILENAME
             and manifest['output_bytes'] == len(packet), f'{name}: manifest output identity differs')
        need((first / 'SHA256SUMS.txt').read_text() == f'{digest}  {FILENAME}\n', f'{name}: checksum file differs')
        rows.append(dict(test=name, result='PASS', output_identity=manifest['output_identity'],
                         output_sha256=digest, manifest_sha256=sha((first / 'manifest.json').read_bytes()),
                         repeated_files=[FILENAME, 'manifest.json', 'SHA256SUMS.txt']))
        candidates[name] = candidate
        print(f'{name}: reproducible and independently verified', flush=True)
    return candidates


def changed_byte(data, offset):
    changed = bytearray(data)
    changed[offset] ^= 1
    return bytes(changed)


def check_cli_rejections(temp, stock, model, original, weights, parameter_offset, rows):
    bad_stock = temp / 'wrong-stock.bin'
    bad_stock.write_bytes(changed_byte(original, -1))
    bad_model = temp / 'damaged-model.bin'
    bad_model.write_bytes(changed_byte(weights, parameter_offset))
    cases = (
        ('wrong stock input', bad_stock, model, 'Input must match the official Nikon Z8 C 3.11 SHA-256'),
        ('damaged input weights', stock, bad_model, 'Model must match a reviewed model length and SHA-256'),
    )
    for index, (name, stock_path, model_path, diagnostic) in enumerate(cases):
        out = temp / f'rejected-{index}'
        result = run_builder(stock_path, (), model_path, out, optimized=True)
        need(result.returncode != 0 and diagnostic in result.stderr and not out.exists(),
             f'{name}: expected rejection without output: {result.stderr.strip()}')
        rows.append(dict(test=name, result='REJECTED', diagnostic=result.stderr.strip(), output_created=False))


def check_package_rejections(original, model_packet, combined, model_id, recipe, other_model_ids, rows):
    package = Package(model_packet)
    start = int(recipe['offset'], 16)
    cases = (
        ('damaged packaged weights with valid checksums', start + recipe['parameter_offset'], 'Output model hash differs'),
        ('change outside model range with valid checksums', start + recipe['bytes'], 'outside declared windows'),
    )
    for name, offset, diagnostic in cases:
        edited = bytearray(package.eg)
        edited[offset] ^= 1
        edited[-2:] = binascii.crc_hqx(edited[:-2], 0).to_bytes(2, 'big')
        candidate = package.replace_eg(bytes(edited), package.modules[2]['name'])[0]
        rejected(rows, name, diagnostic, lambda: verify_build(original, candidate, (), model_id))

    rejected(rows, 'damaged package digest', 'SHA1 mismatch',
             lambda: verify_build(original, changed_byte(model_packet, 0), (), model_id))
    rejected(rows, 'damaged package trailer', 'Body CRC or trailer mismatch',
             lambda: verify_build(original, changed_byte(model_packet, -1), (), model_id))
    rejected(rows, 'undeclared model in feature package', 'outside declared windows',
             lambda: verify_build(original, combined, features.FEATURES, None))
    for other_id in other_model_ids:
        rejected(rows, f'wrong expected model ({other_id})', 'Output model hash differs',
                 lambda other=other_id: verify_build(original, model_packet, (), other))


def check_conflicts(temp, original, weights, combined, model_id, recipe, rows):
    eg = Package(original).eg
    start = int(recipe['offset'], 16) + recipe['parameter_offset']
    image = Image(eg)
    image.put(start, eg[start:start + 1], 'test edit overlapping model parameters')
    with patch.object(features, 'compose', return_value=(image, {}, [])):
        rejected(rows, 'builder rejects an overlapping feature edit', 'overlaps',
                 lambda: features.build(eg, VERSION, TAG, features.FEATURES, model=weights))

    # The injected recipe matches the actual bytes in the shared window. Only the
    # overlapping declaration makes this otherwise valid candidate fail.
    fixture = temp / 'conflicting-verifier'
    resources = fixture / 'resources'
    resources.mkdir(parents=True)
    for name in ('input.json', 'models.json'):
        shutil.copyfile(ROOT / 'resources' / name, resources / name)
    catalog = json.loads((ROOT / 'resources/combinations.json').read_text())
    selection = catalog['profiles']['+'.join(features.FEATURES)]
    selection['patches'].append(len(catalog['patches']))
    prefix = recipe['parameter_offset']
    catalog['patches'].append(dict(offset=hex(start), bytes=1, old_sha256=sha(eg[start:start + 1]),
                                   new_sha256=sha(weights[prefix:prefix + 1])))
    (resources / 'combinations.json').write_text(json.dumps(catalog), encoding='utf-8')
    with patch.object(verify, 'HERE', fixture):
        rejected(rows, 'verifier rejects overlapping declared ranges', 'Overlapping edits',
                 lambda: verify_build(original, combined, features.FEATURES, model_id))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--stock', type=Path, required=True)
    ap.add_argument('--model', type=Path, required=True)
    ap.add_argument('--model-id', help='Expected reviewed model ID; defaults to matching models.json by SHA-256')
    ap.add_argument('--code-source', choices=['prebuilt', 'source'], default='prebuilt')
    ap.add_argument('--compiler', help='Clang executable; requires --code-source source')
    ap.add_argument('--report', type=Path, required=True)
    args = ap.parse_args()
    need(not args.report.exists(), 'Report exists')
    models = json.loads((ROOT / 'resources/models.json').read_text())
    original, weights = args.stock.read_bytes(), args.model.read_bytes()
    require_official_input(original)
    weight_sha = sha(weights)
    if args.model_id is not None:
        need(args.model_id in models, f'Unknown model ID: {args.model_id}')
        model_id = args.model_id
    else:
        matched = [k for k, v in models.items() if len(weights) == v['bytes'] and weight_sha == v['sha256']]
        need(len(matched) == 1, 'Test model identity differs')
        model_id = matched[0]
    recipe = models[model_id]
    need(len(weights) == recipe['bytes'] and weight_sha == recipe['sha256'], 'Test model identity differs')
    other_model_ids = [k for k, v in models.items() if k != model_id and v['offset'] == recipe['offset']]
    rows, failures = [], []
    try:
        with tempfile.TemporaryDirectory(prefix='nikon-model-validation-') as directory:
            temp = Path(directory)
            candidates = check_reproducibility(temp, args.stock, args.model, model_id, original, rows,
                                               code_source=args.code_source, compiler=args.compiler)
            check_cli_rejections(temp, args.stock, args.model, original, weights, recipe['parameter_offset'], rows)
            model_packet = candidates['model-only'].read_bytes()
            combined = candidates['features-and-model'].read_bytes()
            check_package_rejections(original, model_packet, combined, model_id, recipe, other_model_ids, rows)
            check_conflicts(temp, original, weights, combined, model_id, recipe, rows)
        need(sha(args.stock.read_bytes()) == sha(original) and sha(args.model.read_bytes()) == weight_sha,
             'A test input changed')
    except Exception as error:
        failures.append(str(error))
        raise
    finally:
        report = dict(status='FAIL' if failures else 'PASS', model_id=model_id, tests=rows, failures=failures,
                      scope='Offline CLI builds, independent verification, and rejection of invalid inputs',
                      input_sha256=sha(original), model_sha256=weight_sha,
                      checker_sha256=sha(Path(__file__).read_bytes()))
        with args.report.open('x', encoding='utf-8') as output:
            json.dump(report, output, indent=2)
            output.write('\n')


if __name__ == '__main__':
    main()
