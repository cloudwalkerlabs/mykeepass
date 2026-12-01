#!/usr/bin/env python3
"""Validate versioned cross-language wire fixtures; never print message bodies."""
import json
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1] / 'protocol' / 'v1'


def load(name):
    return json.loads((ROOT / name).read_text())


def main():
    schema = load('schema.json')
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    methods = load('methods.json')
    errors = dict(zip(
        schema['$defs']['Error']['properties']['code']['enum'],
        schema['$defs']['Error']['properties']['data']['properties']['kind']['enum'],
    ))
    count = 0
    exercised = set()
    for case in load('fixtures/cases.json')['scenarios']:
        pending = {}
        for message in case['messages']:
            # Do not use validate(): its exception embeds secret input values.
            assert not list(validator.iter_errors(message)), case['name']
            if 'id' in message and 'method' in message:
                assert message['id'] not in pending, case['name']
                pending[message['id']] = message['method']
                exercised.add(message['method'])
            elif 'id' in message:
                method = pending.pop(message['id'])
                if 'result' in message:
                    result_schema = {**schema, '$ref': methods[method]['result']['$ref']}
                    result_schema.pop('oneOf')
                    assert not list(Draft202012Validator(result_schema).iter_errors(message['result'])), case['name']
                else:
                    error = message['error']
                    assert errors[error['code']] == error['data']['kind'], case['name']
                    if error['code'] == -32007:
                        assert 'receipt' in error['data'], case['name']
            count += 1
        assert not pending, case['name']
    for case in load('fixtures/cases.json')['invalidMessages']:
        assert list(validator.iter_errors(case['message'])), case['name']
    request_methods = {branch['properties']['method']['const'] for branch in schema['$defs']['Request']['oneOf']}
    assert request_methods == methods.keys() == exercised
    for method, spec in methods.items():
        assert spec['lane'] in ('normal', 'control'), method
        for field in ('params', 'result'):
            assert spec[field]['$ref'].removeprefix('#/$defs/') in schema['$defs'], method
    print(f'Protocol v1: {len(methods)} methods, {count} scenario messages, '
          f"{len(load('fixtures/cases.json')['invalidMessages'])} negative fixtures passed")


if __name__ == '__main__':
    main()
