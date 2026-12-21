#!/usr/bin/python
# Copyright 2026 the smallca authors
# SPDX-License-Identifier: Apache-2.0
"""smallca crl revoke as an Ansible module."""

from __future__ import annotations

DOCUMENTATION = r"""
module: crl_revoke
short_description: Record a certificate as revoked in the issuer's revocation database
version_added: 0.1.0
description:
- Appends a serial to the issuer's revocation database (a JSON file beside the issuer certificate). Nothing
  is signed; run M(newen_systems.smallca.crl) afterwards to publish the CRL.
- The database is append-only. A serial already recorded reports changed false and keeps its first reason.
  With O(cert), a certificate of another issuer is refused.
- 'Runs the smallca binary on the target host, which is usually the control node through C(delegate_to:
  localhost).'
options:
  root_dir:
    description: Root directory, to revoke a certificate the root issued (an intermediate).
    type: path
  issuer_cert:
    description: CA certificate that issued the certificate, instead of O(root_dir).
    type: path
  db:
    description: Revocation database. Default is beside the issuer certificate, for example C(root.crl-db.json).
    type: path
  serial:
    description: Serial to revoke, decimal, colon hex or 0x hex.
    type: str
  cert:
    description: Certificate to revoke, instead of O(serial).
    type: path
  reason:
    description: RFC 5280 revocation reason.
    type: str
    required: true
    choices:
    - unspecified
    - keyCompromise
    - cACompromise
    - affiliationChanged
    - superseded
    - cessationOfOperation
    - privilegeWithdrawn
    - aACompromise
  smallca_path:
    description: Path to the smallca binary, or a name looked up in PATH.
    type: path
    default: smallca
attributes:
  check_mode:
    support: full
    description: 'Runs smallca with C(--dry-run): reports the change without writing.'
  diff_mode:
    support: none
    description: Not supported.
author:
- smallca authors (@newen-systems)
"""

EXAMPLES = r"""
- name: Revoke a retired web server certificate
  newen_systems.smallca.crl_revoke:
    issuer_cert: /srv/pki/issuing.crt
    cert: /srv/pki/old-web.crt
    reason: superseded
  delegate_to: localhost
"""

RETURN = r"""
changed:
  description: Whether smallca wrote (or, in check mode, would write) a file.
  returned: always
  type: bool
db:
  description: Path of the revocation database.
  returned: success
  type: str
serial:
  description: Certificate serial number, in decimal.
  returned: success
  type: str
reason:
  description: Recorded revocation reason.
  returned: success
  type: str
revoked_at:
  description: Time the serial was recorded as revoked (RFC 3339).
  returned: success
  type: str
revoked_count:
  description: Number of revoked serials in the database or CRL.
  returned: success
  type: int
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.newen_systems.smallca.plugins.module_utils.smallca import flags, run

ARGUMENT_SPEC = {
    'root_dir': {
        'type': 'path',
    },
    'issuer_cert': {
        'type': 'path',
    },
    'db': {
        'type': 'path',
    },
    'serial': {
        'type': 'str',
    },
    'cert': {
        'type': 'path',
    },
    'reason': {
        'type': 'str',
        'required': True,
        'choices': [
            'unspecified',
            'keyCompromise',
            'cACompromise',
            'affiliationChanged',
            'superseded',
            'cessationOfOperation',
            'privilegeWithdrawn',
            'aACompromise',
        ],
    },
    'smallca_path': {
        'type': 'path',
        'default': 'smallca',
    },
}

FLAGS = [
    ('root_dir', '--root-dir', 'str'),
    ('issuer_cert', '--issuer-cert', 'str'),
    ('db', '--db', 'str'),
    ('serial', '--serial', 'str'),
    ('cert', '--cert', 'str'),
    ('reason', '--reason', 'str'),
]


def main():
    module = AnsibleModule(
        argument_spec=ARGUMENT_SPEC,
        supports_check_mode=True,
        mutually_exclusive=[
            ('root_dir', 'issuer_cert'),
            ('serial', 'cert'),
        ],
        required_one_of=[
            ('root_dir', 'issuer_cert'),
            ('serial', 'cert'),
        ],
        required_together=[],
    )
    argv = ['crl', 'revoke'] + flags(module.params, FLAGS)
    stdin = None
    result = run(module, argv, password=None, stdin=stdin, ok_codes=(0,), dry_run=True)[1]
    module.exit_json(**result)


if __name__ == "__main__":
    main()
