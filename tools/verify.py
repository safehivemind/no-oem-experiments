#!/usr/bin/env python3
"""Reviewer entry point: archived deployment checks, optional live RPC checks,
and explicit coverage of all three participant evidence paths. Never signs.
Exit 0: complete; 1: invalid evidence/check error; 2: incomplete experiment.
"""
import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

from web3 import Web3

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from common.run_evidence import TlsHistoricalPeerView, verify_run  # noqa: E402
from common.measured_peer_evidence import MeasuredPeerView, raw as measured_raw  # noqa: E402
from common.negative_controls import (  # noqa: E402
    NAMES as NEGATIVE_NAMES, RustExactProofReplay, SilabsMeasuredCodeReplay,
    TlsFreshSilabsDuplicateClaimReplay, TlsPolicyChain, check_negative_controls,
)
from common.protocol import decode_transcript  # noqa: E402
from common.rpc_archive import MAX_TAPE, RecordingProvider, ReplayProvider  # noqa: E402
from common.independent_claimant import check_independent_claimant  # noqa: E402
from common.pixel_consensus_replay import (  # noqa: E402
    MissingPixelCapture, verify_pixel_consensus,
)
from common.recovery_evidence import verify_recovery  # noqa: E402
from common.run_evidence import HistoricalReadUnavailable, MissingMeasuredEvidence  # noqa: E402
from common.silabs_admission import request_valid_until  # noqa: E402
from common.dstack_deployment import (  # noqa: E402
    HistoricalStateUnavailable, check_live as check_dstack_adapter_live,
    check_offline as check_dstack_adapter_offline,
)
from common.dstack_base_history import (  # noqa: E402
    MissingHistory as BaseHistoryMissing,
    check_offline as check_base_history_offline,
    check_live as check_base_history_live,
)
from tools.verify_dstack_quote import QuoteCheckError, verify_capture  # noqa: E402
from tools.capture_canary_controls import capture as capture_canary_controls  # noqa: E402
from tools import check_silabs_custody  # noqa: E402

ROLES = ('dstack', 'pixel', 'silabs')
CONTRACTS = ('registry', 'app_policy', 'application')
CONTRACT_NAMES = {'registry': 'TEEBridge', 'app_policy': 'AppRegistry', 'application': 'DemoV1'}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def local_file(root, name):
    p = PurePosixPath(name)
    require(not p.is_absolute() and '..' not in p.parts and str(p) == name, 'unsafe evidence path')
    require(not any(x in {'.git', '.local'} or x.startswith('.env') for x in p.parts), 'private evidence path')
    result = root.joinpath(*p.parts)
    require(all(not root.joinpath(*p.parts[:i]).is_symlink() for i in range(1, len(p.parts)+1)), 'symlink evidence path')
    require(result.is_file(), 'missing file: ' + name)
    return result


def hexstr(value):
    return value.lower() if isinstance(value, str) else '0x' + bytes(value).hex()


def unique_json(data):
    def obj(pairs):
        value = {}
        for key, item in pairs:
            require(key not in value, 'duplicate JSON key: ' + key)
            value[key] = item
        return value
    return json.loads(data, object_pairs_hook=obj)


def check_run_manifest(manifest, run):
    require(isinstance(run, dict), 'run evidence must be a JSON object')
    app = manifest.get('contracts', {}).get('application', {}).get('address')
    require(isinstance(app, str) and run.get('application') == app.lower(),
            'run application differs from selected manifest authority')
    require(run.get('run_id') == manifest.get('run_id'),
            'run ID differs from selected manifest run')
    participants = run.get('participants')
    require(isinstance(participants, dict), 'run participants missing')
    for role in ROLES:
        node = participants.get(role)
        require(isinstance(node, dict), 'run participant missing: ' + role)
        planned = manifest.get('planned_categories', {}).get(role, {}).get('category')
        if planned:
            require(node.get('category_id') == planned,
                    'run category differs from planned policy: ' + role)
        selected = manifest.get('cohort', {}).get(role, {})
        for manifest_key, run_key in (('member_id', 'member_id'), ('category_id', 'category_id')):
            if selected.get(manifest_key):
                require(node.get(run_key) == selected[manifest_key],
                        'run participant differs from manifest: ' + role + '.' + manifest_key)


def selected_measured_peer_evidence(root, manifest, run=None):
    """Read only explicit reviewer-manifest selectors, never courier status."""
    selected = manifest.get('measured_peer_evidence')
    if selected is None:
        return {}, {}
    require(isinstance(selected, dict) and selected and set(selected) <= set(ROLES),
            'measured peer selectors must name known roles')
    pins, admissions = {}, {}
    for role, node in selected.items():
        require(isinstance(node, dict) and set(node) ==
                {'pins', 'pins_sha256', 'admission', 'admission_sha256'},
                role + ' measured peer selector fields differ')
        for kind in ('pins', 'admission'):
            name = node[kind]
            require(isinstance(name, str), role + ' selected ' + kind + ' path invalid')
            source = local_file(root, name)
            require(source.stat().st_size <= 16 * 1024 * 1024,
                    role + ' selected ' + kind + ' exceeds size bound')
            digest = node[kind + '_sha256']
            require(isinstance(digest, str) and len(digest.removeprefix('0x')) == 64 and
                    hashlib.sha256(source.read_bytes()).hexdigest() == digest.removeprefix('0x').lower(),
                    role + ' selected ' + kind + ' SHA-256 differs')
            record = unique_json(source.read_text())
            require(isinstance(record, dict) and record.get('schema') ==
                    'no-oem-measured-peer-' + kind + '-v1' and record.get('role') == role and
                    set(record) == {'schema', 'role', kind},
                    role + ' selected ' + kind + ' schema differs')
            value = record[kind]
            require(isinstance(value, dict) and not any(k in value for k in ('verified', 'status', 'test_only')),
                    role + ' selected ' + kind + ' must contain raw proof/pins, not verdict flags')
            (pins if kind == 'pins' else admissions)[role] = value
        if run is not None:
            participant = run['participants'][role]
            require(pins[role].get('member_id') == participant['member_id'] and
                    pins[role].get('category') == participant['category_id'] and
                    pins[role].get('application') == run['application'],
                    role + ' selected measured pins differ from run')
    return pins, admissions


def selected_run_archive(root, manifest):
    """Load an explicitly pinned raw RPC tape, without trusting its origin."""
    selected = manifest.get('run_chain_archive')
    if selected is None:
        return None
    require(isinstance(selected, dict) and set(selected) == {'path', 'sha256'},
            'run_chain_archive selector fields differ')
    require(isinstance(selected['path'], str), 'run_chain_archive path invalid')
    source = local_file(root, selected['path'])
    require(source.stat().st_size <= MAX_TAPE + 1, 'run RPC archive exceeds size bound')
    data = source.read_bytes()
    digest = selected['sha256']
    require(isinstance(digest, str) and len(digest.removeprefix('0x')) == 64 and
            hashlib.sha256(data).hexdigest() == digest.removeprefix('0x').lower(),
            'run RPC archive SHA-256 differs')
    return ReplayProvider.from_bytes(data, expected_chain_id=manifest['chain_id'])


def selected_recovery_archive(root, manifest):
    """Load a separate SHA-selected raw RPC tape for the later recovery run."""
    selected = manifest.get('recovery_chain_archive')
    if selected is None:
        return None
    require(isinstance(selected, dict) and set(selected) == {'path', 'sha256'},
            'recovery_chain_archive selector fields differ')
    require(isinstance(selected['path'], str), 'recovery chain archive path invalid')
    source = local_file(root, selected['path'])
    require(source.stat().st_size <= MAX_TAPE + 1, 'recovery RPC archive exceeds size bound')
    data = source.read_bytes()
    digest = selected['sha256']
    require(isinstance(digest, str) and len(digest.removeprefix('0x')) == 64 and
            hashlib.sha256(data).hexdigest() == digest.removeprefix('0x').lower(),
            'recovery RPC archive SHA-256 differs')
    return ReplayProvider.from_bytes(data, expected_chain_id=manifest['chain_id'])


def selected_negative_controls(root, manifest):
    """Load eight separately selected raw rejection captures, never verdict flags."""
    selected = manifest.get('negative_controls')
    if selected is None:
        return None
    require(isinstance(selected, dict) and set(selected) == {'path', 'sha256'},
            'negative_controls selector fields differ')
    source = local_file(root, selected['path'])
    require(source.stat().st_size <= 16 * 1024 * 1024,
            'negative controls capture exceeds size bound')
    data = source.read_bytes()
    require(hashlib.sha256(data).hexdigest() == selected['sha256'].removeprefix('0x').lower(),
            'negative controls capture SHA-256 differs')
    record = unique_json(data.decode('utf-8'))
    require(isinstance(record, dict) and set(record) == {'schema', 'cases'} and
            record['schema'] == 'no-oem-negative-controls-v1' and
            isinstance(record['cases'], dict) and set(record['cases']) == set(NEGATIVE_NAMES),
            'negative controls capture schema differs')
    return record['cases']


def selected_negative_chain_archive(root, manifest):
    """Use a separate exact RPC tape so baseline-run calls remain exact."""
    selected = manifest.get('negative_controls_chain_archive')
    if selected is None:
        return None
    require(isinstance(selected, dict) and set(selected) == {'path', 'sha256'},
            'negative_controls_chain_archive selector fields differ')
    source = local_file(root, selected['path'])
    require(source.stat().st_size <= MAX_TAPE + 1,
            'negative controls RPC archive exceeds size bound')
    data = source.read_bytes()
    require(hashlib.sha256(data).hexdigest() == selected['sha256'].removeprefix('0x').lower(),
            'negative controls RPC archive SHA-256 differs')
    return ReplayProvider.from_bytes(data, expected_chain_id=manifest['chain_id'])


def selected_negative_proof_pins(root, manifest):
    selected = manifest.get('negative_controls_proof_pins')
    if selected is None:
        return None
    require(isinstance(selected, dict) and set(selected) == {'path', 'sha256'},
            'negative_controls_proof_pins selector fields differ')
    source = local_file(root, selected['path'])
    require(source.stat().st_size <= 1024 * 1024,
            'negative controls proof pins exceed size bound')
    data = source.read_bytes()
    require(hashlib.sha256(data).hexdigest() == selected['sha256'].removeprefix('0x').lower(),
            'negative controls proof pins SHA-256 differs')
    pins = unique_json(data.decode('utf-8'))
    require(isinstance(pins, dict) and pins,
            'negative controls proof pins invalid')
    return pins


def selected_independent_claimant(root, manifest):
    selected = manifest.get('independent_claimant')
    if selected is None:
        return None
    require(isinstance(selected, dict) and set(selected) == {'path', 'sha256'},
            'independent_claimant selector fields differ')
    require(isinstance(selected['path'], str), 'independent claimant path invalid')
    source = local_file(root, selected['path'])
    require(source.stat().st_size <= 16 * 1024,
            'independent claimant selector exceeds size bound')
    raw = source.read_bytes()
    digest = selected['sha256']
    require(isinstance(digest, str) and len(digest.removeprefix('0x')) == 64 and
            hashlib.sha256(raw).hexdigest() == digest.removeprefix('0x').lower(),
            'independent claimant selector SHA-256 differs')
    return unique_json(raw.decode('utf-8'))


def check_nft_display(root, manifest):
    """Replay a pinned explorer observation; screenshot pixels remain host observed."""
    selected = manifest.get('nft_display')
    if selected is None:
        return None
    require(isinstance(selected, dict) and set(selected) == {'path', 'sha256'},
            'NFT display selector fields differ')

    def selected_bytes(item, limit):
        require(isinstance(item, dict) and set(item) == {'path', 'sha256'},
                'NFT display file selector fields differ')
        source = local_file(root, item['path'])
        require(source.stat().st_size <= limit, 'NFT display file exceeds size bound')
        data = source.read_bytes()
        require(hashlib.sha256(data).hexdigest() == item['sha256'].removeprefix('0x').lower(),
                'NFT display file SHA-256 differs')
        return data

    observation = unique_json(selected_bytes(selected, 16 * 1024).decode('utf-8'))
    require(observation.get('schema') == 'no-oem-nft-display-observation-v1' and
            observation.get('role') == 'pixel' and observation.get('chain_id') == 11155111,
            'NFT display observation identity differs')
    screenshot = selected_bytes(observation['screenshot'], 8 * 1024 * 1024)
    require(screenshot.startswith(b'\x89PNG\r\n\x1a\n') and len(screenshot) > 1024,
            'NFT display screenshot is not a PNG')
    api = unique_json(selected_bytes(observation['explorer_response'], 128 * 1024).decode('utf-8'))
    run = unique_json(local_file(root, manifest['run_evidence']).read_text())
    claimant = selected_independent_claimant(root, manifest)
    require(claimant is not None, 'NFT display requires selected independent claimant')
    member = run['participants']['pixel']['member_id']
    category = run['participants']['pixel']['category_id']
    contract = manifest['contracts']['application']['claim_assets']['receipt']['address']
    token_id = str(int(member, 16))
    owner = claimant['wallet']
    require(observation['receipt_contract'].lower() == contract.lower() and
            observation['token_id'] == token_id and
            observation['owner'].lower() == owner.lower() and
            observation['claim_transaction_hash'].lower() == claimant['transaction_hash'].lower(),
            'NFT display observation differs from selected receipt/claimant')
    require(observation['page_url'].lower() ==
            f'https://eth-sepolia.blockscout.com/token/{contract}/instance/{token_id}'.lower() and
            observation['api_url'].lower() ==
            f'https://eth-sepolia.blockscout.com/api/v2/tokens/{contract}/instances/{token_id}'.lower(),
            'NFT display URL differs from selected receipt')
    require(api['id'] == token_id and api['owner']['hash'].lower() == owner.lower() and
            api['token']['address_hash'].lower() == contract.lower() and
            api['token']['type'] == 'ERC-721' and
            api['metadata']['member'].lower() == member.lower() and
            api['metadata']['category'].lower() == category.lower() and
            api['metadata']['name'] == 'No-OEM membership receipt',
            'NFT display API differs from selected receipt/claimant')
    for key in ('screenshot_captured_at_utc', 'api_observed_at_utc'):
        stamp = datetime.fromisoformat(observation[key])
        require(stamp.tzinfo is not None, 'NFT display timestamp lacks timezone')
    return observation['page_url']


def _chain_archive_status(result):
    """Archive consistency covers public chain bindings, not device decisions."""
    required = ([f'peer[{i}] authority' for i in range(6)] +
                [f'peer[{i}] acceptance authority' for i in range(6)] +
                [f'claim[{role}]' for role in ROLES] +
                [f'scope_action[{i}]' for i in range(6)])
    found = {check.name: check.status for check in result.checks}
    if any(found.get(name) == 'FAIL' for name in required) or result.status == 'FAILED':
        return 'FAIL'
    return 'PASS' if all(found.get(name) == 'PASS' for name in required) else 'MISSING'


def check_negative_baseline_selection(cases, run):
    """Prevent valid controls from another run replacing selected baselines."""
    participants = run['participants']
    identities = {(node['member_id'].lower(), node['category_id'].lower())
                  for node in participants.values()}
    for name in ('wrong_key_category', 'stale_challenge', 'revoked_policy',
                 'spoofed_onboard_sender', 'ciphertext_tamper'):
        case = cases[name]
        if case is None:
            continue
        require(isinstance(case, dict) and isinstance(case.get('baseline'), dict),
                name + ' selected baseline missing')
        baseline = case['baseline']
        transcript = decode_transcript(measured_raw(
            baseline.get('transcript'), 520, name + ' transcript'))
        require('0x' + transcript.run_id.hex() == run['run_id'].lower() and
                ('0x' + transcript.sender_member.hex(),
                 '0x' + transcript.sender_category.hex()) in identities and
                ('0x' + transcript.recipient_member.hex(),
                 '0x' + transcript.recipient_category.hex()) in identities,
                name + ' baseline differs from selected run/participants')
        if name in ('spoofed_onboard_sender', 'ciphertext_tamper'):
            selected = [entry['transfer_evidence'] for entry in run.get('scope_actions', [])
                        if isinstance(entry, dict) and
                        isinstance(entry.get('transfer_evidence'), dict)]
            require(any(all(baseline.get(a) == item.get(b) for a, b in (
                ('transcript', 'transcript'), ('signature', 'signature'),
                ('public_key', 'peer_key'), ('envelope', 'envelope')))
                for item in selected), name + ' parcel baseline is absent from selected run')
        else:
            require(any(all(baseline.get(a) == item.get(b) for a, b in (
                ('transcript', 'transcript'), ('signature', 'signature'),
                ('public_key', 'peer_key')))
                for item in run.get('peer_decisions', []) if isinstance(item, dict)),
                name + ' peer baseline is absent from selected run')
    duplicate = cases['duplicate_claim']
    if duplicate is not None:
        claim = run.get('claims', {}).get('silabs', {})
        require(isinstance(duplicate, dict) and
                isinstance(duplicate.get('baseline'), dict) and
                isinstance(claim, dict) and
                duplicate['baseline'].get('transaction_hash') ==
                    claim.get('chain_evidence', {}).get('transaction_hash'),
                'duplicate Claim baseline differs from selected Silicon Labs Claim')


def _claimant_outcome(root, manifest, selected, run, view, *, archive_only):
    if not isinstance(view, MeasuredPeerView):
        return 'MISSING', 'Claim requires replayed chain record and raw measured platform admission'
    try:
        deployment_admin = check_archive(root, manifest, 'application')[0]['deployer']
        checked = check_independent_claimant(
            selected, run, view, deployment_admin=deployment_admin)
        scope = ('supplied archive consistency only; canonical inclusion unproven' if archive_only else
                 'selected HTTPS RPC finalized view; provider trust remains')
        return 'PASS', ('Action-1 Claim ' + checked['transaction_hash'] +
                        ' sent by selected wallet ' + checked['wallet'] +
                        ' under replayed measured admission; distinct from governance/deployer '
                        + checked['governance_admin'] + '; ' + scope +
                        '; separate human/controller unproven')
    except (HistoricalReadUnavailable, MissingMeasuredEvidence) as e:
        return 'MISSING', str(e)
    except ValueError as e:
        return ('MISSING' if str(e).startswith('missing file:') else 'FAIL'), str(e)
    except Exception as e:
        return 'FAIL', str(e)


def check_run_evidence(root, manifest, add, web3=None, rpc=None):
    archive = None
    try:
        archive = selected_run_archive(root, manifest)
    except ValueError as e:
        add('run.archive_consistency',
            'MISSING' if str(e).startswith('missing file:') else 'FAIL', str(e))
    if archive is None and manifest.get('run_chain_archive') is None:
        add('run.archive_consistency', 'MISSING',
            'No SHA-256-selected raw historical RPC tape supplied')
    recovery_archive = None
    recovery_selection_error = False
    try:
        recovery_archive = selected_recovery_archive(root, manifest)
    except ValueError as e:
        recovery_selection_error = True
        add('run.recovery',
            'MISSING' if str(e).startswith('missing file:') else 'FAIL', str(e))
    negative_cases = negative_archive = negative_proof_pins = None
    negative_selection_error = False
    try:
        negative_cases = selected_negative_controls(root, manifest)
        if negative_cases is not None:
            negative_archive = selected_negative_chain_archive(root, manifest)
            negative_proof_pins = selected_negative_proof_pins(root, manifest)
    except Exception as e:
        negative_selection_error = True
        add('run.negative_controls',
            'MISSING' if str(e).startswith('missing file:') else 'FAIL', str(e))
    claimant = None
    claimant_selection_error = False
    try:
        claimant = selected_independent_claimant(root, manifest)
    except ValueError as e:
        claimant_selection_error = True
        add('run.independent_claimant',
            'MISSING' if str(e).startswith('missing file:') else 'FAIL', str(e))
    try:
        pins, admissions = selected_measured_peer_evidence(root, manifest)
        if pins:
            add('run.measured_evidence_selection', 'PASS',
                'Exact public pin/admission files selected by manifest SHA-256; proof replay is separate')
        else:
            add('run.measured_evidence_selection', 'MISSING',
                'No measured peer admission/profile files selected')
    except ValueError as e:
        status = 'MISSING' if str(e).startswith('missing file:') else 'FAIL'
        add('run.measured_evidence_selection', status, str(e))
        if status == 'FAIL':
            add('run.evidence', 'FAIL', 'Malformed measured peer evidence selector')
            return
        pins, admissions = {}, {}
    path = manifest.get('run_evidence')
    if not path:
        if archive is not None:
            add('run.archive_consistency', 'MISSING',
                'Selected raw RPC tape has no selected run record to replay')
        add('run.evidence', 'MISSING', 'No first-hand run record is selected in the manifest')
        return
    try:
        require(isinstance(path, str), 'run_evidence must be a repository-relative path')
        source = local_file(root, path)
        require(source.stat().st_size <= 16 * 1024 * 1024, 'run evidence index exceeds 16 MiB')
        run = unique_json(source.read_text())
        check_run_manifest(manifest, run)
        if pins:
            pins, admissions = selected_measured_peer_evidence(root, manifest, run)
        archived_view = None
        archived = None
        archive_status = None
        archive_claimant = None
        if archive is not None:
            try:
                archived_view = TlsHistoricalPeerView(Web3(archive), manifest)
                if pins:
                    archived_view = MeasuredPeerView(archived_view, root=root,
                                                     pins=pins, admissions=admissions,
                                                     run=run)
                archived = verify_run(run, archived_view)
                for check in archived.checks:
                    add('run.archive.' + check.name.replace(' ', '_'), check.status,
                        check.detail + '; supplied archive only, not independent canonical observation')
                status = _chain_archive_status(archived)
                metadata_ok = getattr(archived_view, 'metadata_results', {})
                metadata_bad = getattr(archived_view, 'metadata_failures', {})
                if metadata_bad:
                    add('run.archive.nft_metadata', 'FAIL',
                        'Supplied archive metadata invalid for: ' + ', '.join(sorted(metadata_bad)))
                    status = 'FAIL'
                elif all(role in metadata_ok for role in ROLES):
                    add('run.archive.nft_metadata', 'PASS',
                        'Three claim-block metadata values agree within supplied archive only')
                else:
                    add('run.archive.nft_metadata', 'MISSING',
                        'Supplied archive lacks three checked claim-block metadata values')
                    if status == 'PASS':
                        status = 'MISSING'
                if claimant is not None:
                    archive_claimant = _claimant_outcome(
                        root, manifest, claimant, run, archived_view, archive_only=True)
                    add('run.archive.independent_claimant', *archive_claimant)
                archive.assert_all_used()
                archive_status = status
                add('run.archive_consistency', status,
                    'Selected raw RPC calls replayed exactly against run chain bindings; '
                    'archive provenance and canonical truth are unproven' if status == 'PASS' else
                    'Selected run or raw RPC tape has failed/incomplete checks; inspect run.archive.*')
            except Exception as e:
                archived_view = None
                archived = None
                archive_status = 'FAIL'
                add('run.archive_consistency', 'FAIL', str(e))
        # A raw tape can establish supplied-record consistency for the offline
        # artifact. Only the independently selected HTTPS provider supplies
        # the separate live canonical observation.
        live_view = TlsHistoricalPeerView(web3, manifest) if web3 is not None and rpc else None
        if live_view is not None and pins:
            live_view = MeasuredPeerView(live_view, root=root,
                                         pins=pins, admissions=admissions,
                                         run=run)
        archive_only = live_view is None and archived_view is not None and archive_status == 'PASS'
        chain_view = archived_view if archive_only else live_view
        result = archived if archive_only else verify_run(run, chain_view)
        if negative_cases is not None and not negative_selection_error:
            try:
                check_negative_baseline_selection(negative_cases, run)
                negative_view = (TlsHistoricalPeerView(Web3(negative_archive), manifest)
                                 if archive_only and negative_archive is not None else
                                 TlsHistoricalPeerView(web3, manifest)
                                 if live_view is not None else None)
                silabs = pins.get('silabs')
                admission_replay = duplicate_replay = None
                if isinstance(silabs, dict) and all(key in silabs for key in (
                        'application', 'category', 'root_fingerprint',
                        'firmware_measurement', 'lifecycle', 'member_id')):
                    lifecycle = silabs['lifecycle']
                    lifecycle = int(lifecycle, 0) if isinstance(lifecycle, str) else lifecycle
                    require(type(lifecycle) is int and 0 <= lifecycle < 2**32,
                            'selected Silicon Labs lifecycle invalid')
                    root_fingerprint = measured_raw(silabs['root_fingerprint'], 32, 'SiLabs root')
                    firmware = measured_raw(silabs['firmware_measurement'], 32, 'SiLabs firmware')
                    admission_replay = SilabsMeasuredCodeReplay(
                        measured_raw(silabs['application'], 20, 'SiLabs application'),
                        measured_raw(silabs['category'], 32, 'SiLabs category'),
                        root_fingerprint, lifecycle, firmware,
                        request_valid_until(admissions['silabs']['request_abi']))
                    adapter = manifest.get('contracts', {}).get('silabs_adapter', {})
                    if negative_view is not None and adapter.get('address') and adapter.get('runtime_keccak'):
                        duplicate_replay = TlsFreshSilabsDuplicateClaimReplay(
                            negative_view, measured_raw(silabs['member_id'], 32, 'SiLabs member'),
                            adapter['address'], measured_raw(adapter['runtime_keccak'], 32,
                                                              'SiLabs adapter runtime'),
                            root_fingerprint, firmware, lifecycle)
                proof_replay = (RustExactProofReplay(negative_proof_pins)
                                if negative_proof_pins is not None else None)
                controls = check_negative_controls(
                    negative_cases,
                    peer_chain=TlsPolicyChain(negative_view) if negative_view is not None else None,
                    admission_replay=admission_replay, proof_replay=proof_replay,
                    duplicate_claim_replay=duplicate_replay)
                for control in controls:
                    add('run.negative_control.' + control.name,
                        control.status, control.detail + '; ' + control.scope)
                if (archive_only and negative_archive is not None and
                        all(control.status == 'PASS' for control in controls)):
                    negative_archive.assert_all_used()
                status = ('FAIL' if result.status == 'FAILED' or
                          any(control.status == 'FAIL' for control in controls) else
                          'PASS' if result.status == 'COMPLETE' and
                          isinstance(chain_view, MeasuredPeerView) and
                          all(control.status == 'PASS' for control in controls) else 'MISSING')
                add('run.negative_controls', status,
                    'Eight baseline-linked rejection gates replayed under independently selected '
                    'platform, proof and chain inputs' if status == 'PASS' else
                    'Selected negative controls or measured baseline remain incomplete/invalid')
            except Exception as e:
                add('run.negative_controls', 'FAIL', str(e))
        if not recovery_selection_error and manifest.get('recovery_evidence') is not None:
            try:
                recovery_view = (TlsHistoricalPeerView(Web3(recovery_archive), manifest)
                                 if archive_only and recovery_archive is not None else
                                 TlsHistoricalPeerView(web3, manifest)
                                 if live_view is not None else None)
                recovery = verify_recovery(
                    root, manifest['recovery_evidence'], baseline_view=chain_view,
                    recovery_view=recovery_view, pixel_pin=pins.get('pixel'),
                    baseline_path=path)
                if recovery.status == 'PASS' and archive_only and recovery_archive is not None:
                    recovery_archive.assert_all_used()
                add(recovery.name, recovery.status, recovery.detail)
            except Exception as e:
                add('run.recovery', 'FAIL', str(e))
        scope_note = '; supplied archive only, canonical inclusion unproven' if archive_only else ''
        for check in result.checks:
            detail = check.detail.replace('finalized', 'recorded') if archive_only else check.detail
            add('run.' + check.name.replace(' ', '_'), check.status, detail + scope_note)
        if result.status == 'FAILED':
            add('run.evidence', 'FAIL', 'Run record, signed evidence or selected chain-record replay failed' + scope_note)
        elif result.status == 'COMPLETE':
            add('run.evidence', 'PASS',
                'All required run records, signatures, chain-record bindings and measured decision/transfer checks passed' + scope_note)
        else:
            add('run.evidence', 'MISSING',
                'Run index checked; at least one named chain, device-decision or transfer gate is missing' + scope_note)
        for role in ROLES:
            successful = getattr(chain_view, 'admission_results', {}) if chain_view else {}
            failed = getattr(chain_view, 'admission_failures', {}) if chain_view else {}
            if role in successful:
                detail = (successful[role].replace('finalized execute', 'recorded execute')
                          .replace('TLS-RPC finality', 'supplied archive checkpoint')
                          if archive_only else successful[role])
                add('participants.' + role + '.admission', 'PASS', detail + scope_note)
            elif role in failed:
                add('participants.' + role + '.admission', 'FAIL', failed[role] + scope_note)
            else:
                add('participants.' + role + '.admission', 'MISSING',
                    'No independently pinned raw platform proof matched the exact finalized execute Request/context/proof for this member')
        metadata = getattr(chain_view, 'metadata_results', {}) if chain_view else {}
        metadata_failures = getattr(chain_view, 'metadata_failures', {}) if chain_view else {}
        if metadata_failures:
            add('run.nft_metadata', 'FAIL',
                'Pinned claim-block receipt metadata differs: ' +
                ', '.join(sorted(metadata_failures)) + scope_note)
        elif all(role in metadata for role in ROLES):
            add('run.nft_metadata', 'PASS',
                'All three categoryOf and exact inert tokenURI values replayed at selected Claim blocks' + scope_note)
        else:
            add('run.nft_metadata', 'MISSING',
                'Authenticated claim-block categoryOf/tokenURI replay is incomplete')
        if result.status != 'FAILED':
            for role in ROLES:
                profile = getattr(chain_view, 'profile_results', {}).get(role) if chain_view else None
                if profile is None:
                    add('run.measured_profile.' + role, 'MISSING',
                        'Raw platform admission/measurement and selected source/build profile not yet replayed')
                else:
                    add('run.measured_profile.' + role, 'PASS',
                        'Source bytes intact and authored build records consistent with independently selected measurement; '
                        + profile.assumption + '; artifact bytes ' + profile.artifact_byte_integrity +
                        '; independent rebuild ' + profile.independent_rebuild + scope_note)
            peer_auth = [c for c in result.checks if c.name.endswith(' authority')]
            if live_view is not None and len(peer_auth) == 12 and all(c.status == 'PASS' for c in peer_auth):
                add('run.tls_historical_peer_state', 'PASS',
                    'Trusted HTTPS RPC reports selected finalized/canonical block, matching DemoV1 and adapter code, category/member state and admitted key hashes')
            else:
                add('run.tls_historical_peer_state', 'MISSING',
                    'Historical peer state not fully checked through block-hash-bound HTTPS RPC')
            claim_checks = [c for c in result.checks if c.name in {f'claim[{role}]' for role in ROLES}]
            if live_view is not None and len(claim_checks) == len(ROLES) and all(c.status == 'PASS' for c in claim_checks):
                add('run.tls_historical_claims', 'PASS',
                    'Trusted HTTPS RPC reports three finalized canonical execute Claim transactions, exact app/asset logs and historical NFT ownership')
            else:
                add('run.tls_historical_claims', 'MISSING',
                    'Three historical claims not fully checked through trusted HTTPS RPC and pinned child assets')
            scope_checks = [c for c in result.checks if c.name.startswith('scope_action[') and c.name.endswith(']')]
            if live_view is not None and len(scope_checks) == 6 and all(c.status == 'PASS' for c in scope_checks):
                add('run.tls_historical_scope_actions', 'PASS',
                    'Trusted HTTPS RPC reports four finalized bootstraps and two receipts with checked member, P-256 possession and scope commitments')
            else:
                add('run.tls_historical_scope_actions', 'MISSING',
                    'Six historical scope actions not fully checked through trusted HTTPS RPC')
            live_chain_complete = (live_view is not None and len(peer_auth) == 12 and
                                   all(c.status == 'PASS' for c in peer_auth) and
                                   len(claim_checks) == len(ROLES) and
                                   all(c.status == 'PASS' for c in claim_checks) and
                                   len(scope_checks) == 6 and
                                   all(c.status == 'PASS' for c in scope_checks))
            add('run.tls_canonical_observation', 'PASS' if live_chain_complete else 'MISSING',
                'Selected HTTPS RPC reports all run chain bindings at finalized canonical checkpoints; provider trust remains' if live_chain_complete else
                'No complete independent HTTPS RPC historical run observation selected')
        try:
            detail = verify_pixel_consensus(root, manifest, run)
            add('run.pixel_consensus_replay', 'PASS', detail)
            pixel_checks = [c for c in result.checks if c.name.startswith('peer[') and
                            (c.name.endswith(' signature') or c.name.endswith(' acceptance math') or
                             c.name.endswith(' local decision'))]
            # The run result is produced by the independent signature,
            # admission, measured-decision and chain replay below this gate.
            # It has no dependency on run.pixel_consensus.
            pixel_admitted = 'pixel' in getattr(chain_view, 'admission_results', {})
            pixel_profile = 'pixel' in getattr(chain_view, 'profile_results', {})
            if (result.status == 'COMPLETE' and pixel_admitted
                    and pixel_profile and pixel_checks and
                    all(c.status == 'PASS' for c in pixel_checks)):
                add('run.pixel_consensus', 'PASS',
                    detail + '; supplied-record offline consistency with measured-source admission/decisions; '
                    'host tape association and selected checkpoint provenance remain explicit assumptions; '
                    'no independent observation of the phone verifier invocation or canonical archive inclusion')
            else:
                add('run.pixel_consensus', 'MISSING',
                    'Proof replay passed, but first-hand measured Pixel admission/decision and full run binding are incomplete')
        except MissingPixelCapture as e:
            add('run.pixel_consensus', 'MISSING', str(e))
        except Exception as e:
            add('run.pixel_consensus', 'FAIL', 'Selected Pixel consensus/proof replay invalid: ' + str(e))
        if claimant is None:
            if not claimant_selection_error:
                add('run.independent_claimant', 'MISSING',
                    'No independently SHA-256-selected claimant wallet/admin/Claim transaction')
        elif archive_only and archive_claimant is not None:
            add('run.independent_claimant', *archive_claimant)
        else:
            add('run.independent_claimant', *_claimant_outcome(
                root, manifest, claimant, run, chain_view, archive_only=False))
        return 'archive' if archive_only else 'live' if live_view is not None else 'none'
    except ValueError as e:
        if str(e).startswith('missing file:'):
            add('run.evidence', 'MISSING', 'Selected first-hand run record is absent')
        else:
            add('run.evidence', 'FAIL', str(e))
    except Exception as e:
        add('run.evidence', 'FAIL', str(e))


def check_dstack_measurement(root, manifest, add):
    """Replay the selected historical TDX quote with independent policy pins."""
    selected = manifest.get('dstack_measurement')
    if not selected:
        add('participants.dstack.quote', 'MISSING', 'No fresh dstack quote policy selected')
        return
    try:
        require(isinstance(selected, str), 'dstack measurement selector must be a path')
        policy = unique_json(local_file(root, selected).read_text())
        require(policy.get('schema') == 'no-oem-dstack-measurement-v1', 'wrong dstack measurement schema')
        expected = policy['expected']
        paths = policy['files']
        adapter_path = manifest['contracts']['dstack_adapter']['evidence']
        require(len(adapter_path) == 1, 'expected one dstack adapter record')
        adapter = unique_json(local_file(root, adapter_path[0]).read_text())
        args = adapter['constructor_args']
        require(len(args) == 4, 'wrong dstack adapter constructor')
        require(args[0].lower() == manifest['contracts']['application']['address'].lower(),
                'dstack adapter points at another application')
        require(args[1].lower() == expected['kms_root'].lower(), 'dstack KMS root policy mismatch')
        require(args[2].lower() == expected['app_id'].lower(), 'dstack app policy mismatch')
        require(args[3].lower() == expected['compose_hash'].lower(), 'dstack compose policy mismatch')
        require(adapter['address'].lower() == manifest['contracts']['dstack_adapter']['address'].lower(),
                'dstack adapter address mismatch')
        baseline_path = local_file(root, paths['boot_baseline'])
        require(hashlib.sha256(baseline_path.read_bytes()).hexdigest() ==
                expected['boot_baseline_sha256'].removeprefix('0x').lower(),
                'approved dstack boot baseline hash mismatch')
        baseline = unique_json(baseline_path.read_text())
        require(baseline['os_release']['sha256sum_txt_sha256'] ==
                expected['os_image_hash'].removeprefix('0x').lower(),
                'approved dstack OS release hash mismatch')
        verify_capture(local_file(root, paths['attestation']), local_file(root, paths['collateral']),
                       verified_at=policy['verified_at_unix'], app_id=expected['app_id'],
                       compose_hash=expected['compose_hash'], os_image_hash=expected['os_image_hash'],
                       boot_baseline_path=baseline_path,
                       device_id=expected.get('device_id'))
        add('participants.dstack.quote', 'PASS',
            'Historical Intel TDX quote, TCB collateral, boot baseline, event log and quote-bound compose hash match selected pins and supplied adapter constructor; compose text -> compose hash is not re-runnable (text withheld from the artifact); on-chain adapter, live application and member acceptance are separate checks')
    except (OSError, KeyError, TypeError, ValueError, QuoteCheckError) as e:
        if str(e).startswith('missing file:'):
            add('participants.dstack.quote', 'MISSING', 'Selected dstack measurement file is absent')
        else:
            add('participants.dstack.quote', 'FAIL', str(e))


def check_dstack_base_history(root, manifest, add, base_rpc=None, base_web3=None):
    """Keep supplied archive consistency separate from complete Base RPC coverage."""
    selected = manifest.get('dstack_base_history')
    if not selected:
        add('participants.dstack.base_history.archive', 'MISSING', 'No Base history archive selected')
        add('participants.dstack.base_history.live', 'MISSING', 'No Base history archive selected')
        return
    try:
        require(set(selected) == {'pins', 'archive'}, 'wrong Base history selector')
        pins = unique_json(local_file(root, selected['pins']).read_text())
        archive = unique_json(local_file(root, selected['archive']).read_text())
        require(pins.get('expected_state', 'locked') == 'locked',
                'selected experiment requires locked Base history, not prelock review')
        adapter_path = manifest['contracts']['dstack_adapter']['evidence']
        require(len(adapter_path) == 1, 'expected one selected dstack adapter')
        adapter = unique_json(local_file(root, adapter_path[0]).read_text())
        require(pins['app_id'].lower() == adapter['constructor_args'][2].lower() and
                pins['compose_hash'].lower() == adapter['constructor_args'][3].lower(),
                'Base history pins differ from selected dstack adapter')
        measurement = unique_json(local_file(root, manifest['dstack_measurement']).read_text())['expected']
        require(pins['kms_root'].lower() == measurement['kms_root'].lower() and
                pins['app_id'].lower() == measurement['app_id'].lower() and
                pins['compose_hash'].lower() == measurement['compose_hash'].lower(),
                'Base history pins differ from selected dstack measurement')
        result = check_base_history_offline(pins, archive)
        require(result['status'] == 'MISSING', 'offline Base history unexpectedly claims complete coverage')
        add('participants.dstack.base_history.archive', 'PASS',
            'Supplied raw Base logs, transactions, receipts, creation calldata and implementation runtime replay consistently against selected pins; completeness is not established offline')
    except (ValueError, KeyError, TypeError, OSError) as e:
        status = 'MISSING' if str(e).startswith('missing file:') else 'FAIL'
        add('participants.dstack.base_history.archive', status, str(e))
        add('participants.dstack.base_history.live', 'MISSING', 'Base archive replay did not pass')
        return
    if not base_rpc and base_web3 is None:
        add('participants.dstack.base_history.live', 'MISSING',
            'Supply --base-rpc for canonical complete-history and historical-state comparison')
        return
    try:
        if base_rpc:
            require(base_rpc.startswith('https://'), 'Base RPC URL must use HTTPS')
        w = base_web3 if base_web3 is not None else Web3(Web3.HTTPProvider(base_rpc, request_kwargs={'timeout': 25}))
        result = check_base_history_live(w, pins, archive)
        add('participants.dstack.base_history.live', result['status'], result['detail'])
    except BaseHistoryMissing as e:
        add('participants.dstack.base_history.live', 'MISSING', str(e))
    except Exception as e:
        add('participants.dstack.base_history.live', 'FAIL', str(e))


def check_archive(root, manifest, role):
    c = manifest['contracts'][role]
    require(len(c['evidence']) == 1, 'expected one deployment record')
    record = json.loads(local_file(root, c['evidence'][0]).read_text())
    require(record['contract'] == CONTRACT_NAMES[role], 'wrong contract for role: ' + role)
    require(record['chain_id'] == manifest['chain_id'] == 11155111, 'chain mismatch')
    for key in ('address', 'transaction_hash', 'runtime_keccak', 'source_commit'):
        require(record[key].lower() == c[key].lower(), 'manifest/record mismatch: ' + key)
    receipt = record['receipt']
    require(receipt['status'] == 1, 'archived deployment reverted')
    require(receipt['contractAddress'].lower() == c['address'].lower(), 'receipt address mismatch')
    require(hexstr(receipt['transactionHash']) == c['transaction_hash'].lower(), 'receipt transaction mismatch')
    data = json.loads(local_file(root, record['bytecode_file']).read_text())
    require(data['contract'] == record['contract'], 'artifact contract mismatch')
    require(data['sources'], 'missing source hashes')
    for name, digest in data['sources'].items():
        require(Web3.keccak(local_file(root, name).read_bytes()).to_0x_hex() == digest, 'source hash mismatch: ' + name)
    creation = bytes.fromhex(data['creation_hex'].removeprefix('0x'))
    runtime = bytes.fromhex(data['runtime_hex'].removeprefix('0x'))
    require(creation and runtime, 'empty bytecode')
    require(hashlib.sha256(creation).hexdigest() == record['creation_sha256'], 'creation hash mismatch')
    require(Web3.keccak(runtime).to_0x_hex() == c['runtime_keccak'], 'runtime hash mismatch')
    require(record['expected_runtime_keccak'] == c['runtime_keccak'], 'expected runtime mismatch')
    return record, creation, runtime


def check_live(w, record, creation, runtime, block):
    txid = record['transaction_hash']
    receipt = w.eth.get_transaction_receipt(txid)
    saved = record['receipt']
    require(receipt['status'] == 1, 'live deployment reverted')
    require(hexstr(receipt['transactionHash']) == txid.lower(), 'live transaction hash mismatch')
    require(receipt['contractAddress'].lower() == record['address'].lower(), 'live address mismatch')
    require(receipt['blockNumber'] == saved['blockNumber'], 'deployment block mismatch')
    require(hexstr(receipt['blockHash']) == saved['blockHash'].lower(), 'deployment block hash mismatch')
    canonical = w.eth.get_block(receipt['blockNumber'])
    require(hexstr(canonical['hash']) == hexstr(receipt['blockHash']), 'receipt is not in RPC block at recorded height')
    require(block['number'] >= receipt['blockNumber'], 'RPC observation predates deployment')
    tx = w.eth.get_transaction(txid)
    require(hexstr(tx['hash']) == txid.lower(), 'RPC transaction mismatch')
    require(tx['chainId'] == 11155111 and not tx['to'] and tx['value'] == 0, 'wrong creation context')
    require(tx['from'].lower() == record['deployer'].lower() and tx['nonce'] == record['nonce'], 'deployer/nonce mismatch')
    require(bytes(tx['input']) == creation, 'creation bytecode mismatch')
    address = Web3.to_checksum_address(record['address'])
    require(bytes(w.eth.get_code(address, block_identifier=block['number'])) == runtime, 'live runtime mismatch')
    owner = bytes(w.eth.call({'to': address, 'data': '0x8da5cb5b'}, block_identifier=block['number']))
    require(len(owner) == 32 and owner[:12] == b'\0' * 12 and owner[12:].hex() == record['deployer'][2:].lower(), 'owner mismatch')
    # Detect a reorg of the observation block during the sequence of RPC calls.
    require(hexstr(w.eth.get_block(block['number'])['hash']) == hexstr(block['hash']), 'observation block changed; retry')


def verify(root, manifest, rpc=None, web3=None, base_rpc=None, base_web3=None,
           run_web3=None, canary_controls=False, silabs_image=None, silabs_unsigned=False,
           silabs_elf=None):
    checks = []
    def add(name, status, detail):
        checks.append(dict(check=name, status=status, detail=detail))
    report = dict(schema=1, checked_at=datetime.now(timezone.utc).isoformat(),
                  mode='live-rpc' if rpc or web3 or base_rpc or base_web3 else
                       'offline-archive' if manifest.get('run_chain_archive') else 'offline',
                  checks=checks,
                  trust='Archived records are supplied evidence: offline PASS means replay consistency under selected public roots, measurements and author-build assumptions, not canonical chain inclusion. Live deployment, historical peer state, claim and scope-action observations separately trust the selected Sepolia HTTPS RPC; Base history observation trusts the separately selected Base HTTPS RPC. RPC receipts are not independent transaction/log inclusion proofs, Pixel consensus proof or measured device acceptance.')
    if manifest.get('chain_id') != 11155111:
        add('manifest', 'FAIL', 'Expected Ethereum L1 Sepolia, chain 11155111')
    w = None
    block = None
    if rpc or web3:
        try:
            if rpc:
                require(rpc.startswith('https://'), 'live RPC URL must use HTTPS')
            w = web3 if web3 is not None else Web3(Web3.HTTPProvider(rpc, request_kwargs={'timeout': 20}))
            require(w.eth.chain_id == 11155111, 'RPC returned wrong chain')
            block = w.eth.get_block('latest')
            report['rpc'] = rpc or 'test-provider'
            report['observation_block'] = dict(number=block['number'], hash=hexstr(block['hash']))
            add('rpc.chain', 'PASS', 'RPC reports Ethereum L1 Sepolia')
        except Exception as e:
            add('rpc.chain', 'FAIL', str(e))
            w = None
    for role in CONTRACTS:
        if role not in manifest.get('contracts', {}) or manifest['contracts'][role].get('status') == 'pending':
            add('contracts.' + role, 'MISSING', 'No deployment recorded')
            continue
        try:
            record, creation, runtime = check_archive(root, manifest, role)
            add('contracts.' + role + '.archive', 'PASS', 'Supplied source hashes, bytecode hashes and deployment record agree; compiling source and chain inclusion are not checked offline')
            if w is not None and block is not None:
                check_live(w, record, creation, runtime, block)
                add('contracts.' + role + '.live', 'PASS', 'Selected RPC reports matching creation, block receipt, exact runtime and owner at observation block')
        except Exception as e:
            add('contracts.' + role, 'FAIL', str(e))
    if manifest.get('contracts', {}).get('dstack_adapter', {}).get('status') == 'pending':
        add('contracts.dstack_adapter', 'MISSING', 'No dstack adapter deployment recorded')
    elif manifest.get('contracts', {}).get('dstack_adapter'):
        try:
            adapter, creation, runtime = check_dstack_adapter_offline(root, manifest, local_file)
            add('contracts.dstack_adapter.archive', 'PASS',
                'Supplied source hashes, compiler artifact, ABI constructor, immutable runtime and recorded receipts agree; no source compilation or chain inclusion checked offline')
            if w is not None and block is not None:
                try:
                    check_dstack_adapter_live(w, manifest, adapter, creation, runtime)
                    add('contracts.dstack_adapter.live', 'PASS',
                        'Selected HTTPS RPC reports canonical finalized deployment, registration, enable events and exact adapter/category/pause state at the recorded checkpoint')
                except HistoricalStateUnavailable as e:
                    add('contracts.dstack_adapter.live', 'MISSING', str(e))
                except Exception as e:
                    add('contracts.dstack_adapter.live', 'FAIL', str(e))
        except Exception as e:
            add('contracts.dstack_adapter.archive', 'FAIL', str(e))
    else:
        add('contracts.dstack_adapter', 'MISSING', 'No dstack adapter selected')
    check_dstack_measurement(root, manifest, add)
    check_dstack_base_history(root, manifest, add, base_rpc, base_web3)
    run_source = check_run_evidence(root, manifest, add,
                                    run_web3 if run_web3 is not None else w, rpc)
    report['run_chain_source'] = run_source or 'none'
    if not any(c['check'] == 'run.pixel_consensus' for c in checks):
        add('run.pixel_consensus', 'MISSING',
            'No selected Pixel consensus/account/storage proof and measured decision')
    if not any(c['check'] == 'run.nft_metadata' for c in checks):
        add('run.nft_metadata', 'MISSING',
            'No canonical Claim-block categoryOf/tokenURI replay for all three receipts')
    if not any(c['check'] == 'run.negative_controls' for c in checks):
        add('run.negative_controls', 'MISSING',
            'No independently replayed baseline-linked rejection controls are selected')
    if not any(c['check'] == 'run.independent_claimant' for c in checks):
        add('run.independent_claimant', 'MISSING',
            'No selected first-hand finalized Claim with distinct wallet and measured admission')
    profile_checks = [next((c['status'] for c in checks if c['check'] ==
                            'run.measured_profile.' + role), 'MISSING') for role in ROLES]
    if all(status == 'PASS' for status in profile_checks):
        add('builds.measured_binary_reconciliation', 'PASS',
            'Selected source bytes and authored build reports are consistent with replayed measurements under explicit author-provenance assumptions; an independent rebuild remains optional and separately MISSING if absent')
    else:
        add('builds.measured_binary_reconciliation',
            'FAIL' if 'FAIL' in profile_checks else 'MISSING',
            'Measured source/build profile replay incomplete for: ' +
            ', '.join(role for role, status in zip(ROLES, profile_checks) if status != 'PASS'))
    custody_src = root / 'silabs/rpc-client/fw/scope_custody_v1.c'
    if not custody_src.is_file():
        add('builds.silabs.custody_source', 'MISSING', 'missing file: silabs/rpc-client/fw/scope_custody_v1.c')
    else:
        try:
            add('builds.silabs.custody_source', 'PASS',
                'scope_custody_v1.c: ' + check_silabs_custody.check_source(custody_src))
        except Exception as e:
            add('builds.silabs.custody_source', 'FAIL', str(e))
    if silabs_image is None:
        add('builds.silabs.admitted_image', 'MISSING',
            'Admitted SiMG301 S37 (762,386 bytes, SHA-256 53db29ce…) is external (data/index.json external_pending_archive); '
            'supply it or a silabs/rpc-client/build.sh rebuild with --silabs-image [--silabs-unsigned] [--silabs-elf]')
    else:
        try:
            lo, img, props, arot = check_silabs_custody.check_image(silabs_image, silabs_unsigned)
            if silabs_elf:
                check_silabs_custody.check_elf(silabs_elf, lo, img, props)
            add('builds.silabs.admitted_image', 'PASS',
                f'Supplied {"unsigned build.sh output" if silabs_unsigned else "signed image"} has ARoT {arot} = admitted pin '
                'and holds slot tables 0x7120/0x7130/0x7140, 0x7121/0x7131/0x7141' +
                ('; ELF flash bytes match and define the scope_custody_v1 entry points' if silabs_elf else '; no ELF checked') +
                '; Pixel and dstack measured binaries are not reconciled by this check')
        except Exception as e:
            add('builds.silabs.admitted_image', 'FAIL', str(e))
    if canary_controls:
        try:
            require(root.resolve() == ROOT.resolve(),
                    'canary fixture execution requires the selected reviewer repository root')
            fixture = capture_canary_controls()
            report['canary_fixture'] = fixture
            add('run.canary_controls', 'PASS',
                'Fresh local Forge execution checked the selected DemoV1 detector fixture, exact event, duplicate, invalid-signature and prefixed-message controls; no live device compromise or Sepolia inclusion')
        except FileNotFoundError as e:
            add('run.canary_controls', 'MISSING', 'Forge executable or required fixture file unavailable: ' + str(e))
        except Exception as e:
            add('run.canary_controls', 'FAIL', 'Fresh canary fixture execution failed: ' + str(e))
    else:
        add('run.canary_controls', 'MISSING',
            'Fresh Forge execution of selected valid-unprefixed, duplicate, invalid-signature and prefixed-message controls not requested')
    try:
        page = check_nft_display(root, manifest)
        if page is None:
            add('run.nft_display', 'MISSING',
                'No first-hand wallet/explorer display observation selected')
        else:
            add('run.nft_display', 'PASS',
                'Host-observed Blockscout ERC-721 display screenshot and API response are SHA-256 pinned and match the selected Pixel receipt, owner, member, and category; screenshot pixels are not independently authenticated: ' + page)
    except Exception as e:
        add('run.nft_display',
            'MISSING' if str(e).startswith('missing file:') else 'FAIL', str(e))
    if not any(c['check'] == 'run.recovery' for c in checks):
        add('run.recovery', 'MISSING',
            'No eligible-holder restart recovery and stale-parcel rejection replay')
    # An absent run or missing selected proof leaves admission explicitly
    # MISSING. The run replay may add a narrower PASS or FAIL above only after
    # exact finalized execute Request/proof binding succeeds or fails.
    for role in ROLES:
        if not any(c['check'] == 'participants.' + role + '.admission' for c in checks):
            add('participants.' + role + '.admission', 'MISSING',
                'No independent platform proof and exact finalized DemoV1 admission replay for the selected member')
    by_name = {c['check']: c['status'] for c in checks}
    aggregate_scope = ('; supplied archive chain-record consistency only, canonical inclusion unproven'
                       if run_source == 'archive' else '')

    def aggregate(name, dependencies, detail):
        states = [by_name.get(dep, 'MISSING') for dep in dependencies]
        status = 'FAIL' if 'FAIL' in states else 'MISSING' if any(s != 'PASS' for s in states) else 'PASS'
        add(name, status, detail + aggregate_scope if status == 'PASS' else
            'Required checks not PASS: ' + ', '.join(dep for dep, state in zip(dependencies, states) if state != 'PASS'))
        by_name[name] = status

    # run.evidence is COMPLETE only when common.run_evidence has passed every
    # named transcript, recipient receipt/decision, graffiti, claim, scope
    # action and donor-transfer check. Do not count metadata or a subset.
    for role in ROLES:
        deps = ['participants.' + role + '.admission', 'run.evidence']
        if role == 'dstack':
            deps.append('participants.dstack.quote')
        if role == 'pixel':
            deps.append('run.pixel_consensus')
        aggregate('participants.' + role, deps,
                  'Independent platform admission and every required run check passed for the selected member')
    aggregate('experiment.mutual_attestation',
              ['run.evidence', 'run.negative_controls'] +
              ['participants.' + role for role in ROLES],
              'Three admitted members, six measured directed acceptances and baseline-linked rejection controls passed')
    aggregate('experiment.completion',
        ['experiment.mutual_attestation', 'run.canary_controls',
         'run.independent_claimant', 'run.nft_metadata', 'run.nft_display', 'run.recovery',
         'builds.measured_binary_reconciliation'],
              'All named three-device application and public-claim controls passed')
    # These named TLS-RPC comparisons remain visible, but their absence does
    # not replace the mandatory authenticated run and Pixel proof gates.
    optional_observations = {
        'participants.dstack.base_history.live',
        'contracts.dstack_adapter.live',
        'run.tls_historical_peer_state',
        'run.tls_historical_claims',
        'run.tls_historical_scope_actions',
        'run.tls_canonical_observation',
        'run.archive_consistency',
    }
    required = [c for c in checks if c['check'] not in optional_observations and
                not c['check'].startswith('run.archive.')]
    report['result'] = 'FAIL' if any(c['status'] == 'FAIL' for c in checks) else 'INCOMPLETE' if any(c['status'] != 'PASS' for c in required) else 'PASS'
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--manifest', type=Path, default=ROOT / 'config/experiment.json')
    p.add_argument('--live', action='store_true', help='use the manifest HTTPS RPC')
    p.add_argument('--rpc', help='use an independently chosen RPC instead')
    p.add_argument('--base-rpc', help='independently chosen HTTPS Base RPC for complete KMS app history')
    p.add_argument('--record-run-archive', type=Path,
                   help='capture only historical run RPC calls to a new raw tape file; requires HTTPS RPC')
    p.add_argument('--canary-controls', action='store_true',
                   help='execute the selected local Forge canary detector fixture now')
    p.add_argument('--silabs-image', type=Path,
                   help='admitted SiMG301 S37 (signed, or unsigned build.sh output with --silabs-unsigned)')
    p.add_argument('--silabs-unsigned', action='store_true', help='--silabs-image is the unsigned build.sh output')
    p.add_argument('--silabs-elf', type=Path, help='rpc_client.out from the same build (needs arm-none-eabi binutils)')
    p.add_argument('--json', type=Path, help='save the machine-readable report')
    a = p.parse_args()
    silabs = dict(silabs_image=a.silabs_image, silabs_unsigned=a.silabs_unsigned, silabs_elf=a.silabs_elf)
    manifest = json.loads(a.manifest.read_text())
    selected_rpc = a.rpc or (manifest['rpc'] if a.live else None)
    if a.record_run_archive:
        if not selected_rpc or not selected_rpc.startswith('https://'):
            p.error('--record-run-archive requires an HTTPS RPC')
        if not manifest.get('run_evidence'):
            p.error('--record-run-archive requires a selected run_evidence')
        recording = RecordingProvider(Web3.HTTPProvider(selected_rpc, request_kwargs={'timeout': 20}))
        result = verify(ROOT, manifest, selected_rpc, base_rpc=a.base_rpc,
                        run_web3=Web3(recording), canary_controls=a.canary_controls, **silabs)
        try:
            tape = recording.to_bytes()
        except ValueError as e:
            p.error('run archive capture incomplete: ' + str(e))
        a.record_run_archive.parent.mkdir(parents=True, exist_ok=True)
        with a.record_run_archive.open('xb') as output:
            output.write(tape)
        print('RUN ARCHIVE:', a.record_run_archive,
              'SHA-256:', hashlib.sha256(tape).hexdigest())
    else:
        result = verify(ROOT, manifest, selected_rpc, base_rpc=a.base_rpc,
                        canary_controls=a.canary_controls, **silabs)
    for check in result['checks']:
        print(f"[{check['status']}] {check['check']}: {check['detail']}")
    print('RESULT:', result['result'])
    print(result['trust'])
    if a.json:
        a.json.parent.mkdir(parents=True, exist_ok=True)
        a.json.write_text(json.dumps(result, indent=2) + '\n')
    return {'PASS': 0, 'FAIL': 1, 'INCOMPLETE': 2}[result['result']]


if __name__ == '__main__':
    raise SystemExit(main())
