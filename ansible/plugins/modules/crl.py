#!/usr/bin/python
# Copyright 2026 the smallca authors
# SPDX-License-Identifier: Apache-2.0
"""smallca crl create as an Ansible module."""

from __future__ import annotations

DOCUMENTATION = r"""
module: crl
short_description: Sign a CRL from the issuer's revocation database
version_added: 0.1.0
description:
- Signs an X.509 v2 CRL of every revoked serial, with the root or with an intermediate whose key smallca
  holds in clear. The CRL number increases by one on every new CRL.
- An existing CRL is kept until something is revoked or its nextUpdate is within O(renew_before), so the
  task can run on a schedule.
- 'Runs the smallca binary on the target host, which is usually the control node through C(delegate_to:
  localhost).'
options:
  root_dir:
    description: Directory from M(newen_systems.smallca.root) holding C(root.crt) and C(root.key). Use
      this or O(root_cert) with O(root_key) or O(root_key_content).
    type: path
  root_cert:
    description: Root certificate file, when the root does not live in O(root_dir).
    type: path
  root_key:
    description: Root private key file, when the root does not live in O(root_dir).
    type: path
  root_key_content:
    description: Root private key PEM, for example from a secret manager lookup. Sent to smallca on stdin;
      never written to disk.
    type: str
  password:
    description: Password of an encrypted root key. Sent through a pipe, never on the command line. Omit
      it for a root key stored in clear.
    type: str
  issuer_cert:
    description: Intermediate certificate, instead of the root options.
    type: path
  issuer_key:
    description: Intermediate private key (unencrypted), with O(issuer_cert).
    type: path
  db:
    description: Revocation database. Default is beside the issuer certificate.
    type: path
  crl_out:
    description: PEM CRL output.
    type: path
  crl_der_out:
    description: DER CRL output.
    type: path
  next_update:
    description: CRL validity, for example V(7d). smallca's default is V(7d).
    type: str
  renew_before:
    description: Re-sign when nextUpdate is closer than this, for example V(2d). smallca's default is
      V(2d).
    type: str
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
- name: Publish the issuing CA's CRL
  newen_systems.smallca.crl:
    issuer_cert: /srv/pki/issuing.crt
    issuer_key: /srv/pki/issuing.key
    crl_der_out: /srv/www/pki/issuing.crl
    next_update: 7d
    renew_before: 2d
  delegate_to: localhost
"""

RETURN = r"""
changed:
  description: Whether smallca wrote (or, in check mode, would write) a file.
  returned: always
  type: bool
crl:
  description: PEM CRL output path.
  returned: success
  type: str
crl_der:
  description: DER CRL output path.
  returned: success
  type: str
db:
  description: Path of the revocation database.
  returned: success
  type: str
issuer:
  description: The issuer reported by smallca.
  returned: success
  type: str
crl_number:
  description: CRL number of the CRL now at the output path.
  returned: success
  type: str
this_update:
  description: thisUpdate of the CRL (RFC 3339).
  returned: success
  type: str
next_update:
  description: nextUpdate of the CRL (RFC 3339). Clients that check revocation reject everything after
    it.
  returned: success
  type: str
revoked_count:
  description: Number of revoked serials in the database or CRL.
  returned: success
  type: int
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.newen_systems.smallca.plugins.module_utils.smallca import flags, root_flags, run

ARGUMENT_SPEC = {
    'root_dir': {
        'type': 'path',
    },
    'root_cert': {
        'type': 'path',
    },
    'root_key': {
        'type': 'path',
    },
    'root_key_content': {
        'type': 'str',
        'no_log': True,
    },
    'password': {
        'type': 'str',
        'no_log': True,
    },
    'issuer_cert': {
        'type': 'path',
    },
    'issuer_key': {
        'type': 'path',
        'no_log': False,
    },
    'db': {
        'type': 'path',
    },
    'crl_out': {
        'type': 'path',
    },
    'crl_der_out': {
        'type': 'path',
    },
    'next_update': {
        'type': 'str',
    },
    'renew_before': {
        'type': 'str',
    },
    'smallca_path': {
        'type': 'path',
        'default': 'smallca',
    },
}

FLAGS = [
    ('issuer_cert', '--issuer-cert', 'str'),
    ('issuer_key', '--issuer-key', 'str'),
    ('db', '--db', 'str'),
    ('crl_out', '--crl-out', 'str'),
    ('crl_der_out', '--crl-der-out', 'str'),
    ('next_update', '--next-update', 'str'),
    ('renew_before', '--renew-before', 'str'),
]


def main():
    module = AnsibleModule(
        argument_spec=ARGUMENT_SPEC,
        supports_check_mode=True,
        mutually_exclusive=[
            ('root_dir', 'root_cert'),
            ('root_key', 'root_key_content'),
            ('root_dir', 'issuer_cert'),
            ('root_cert', 'issuer_cert'),
            ('root_key', 'issuer_cert'),
            ('root_key_content', 'issuer_cert'),
            ('password', 'issuer_cert'),
        ],
        required_one_of=[
            ('crl_out', 'crl_der_out'),
        ],
        required_together=[
            ('issuer_cert', 'issuer_key'),
        ],
    )
    argv = ['crl', 'create'] + flags(module.params, FLAGS)
    stdin = None
    if not module.params.get("issuer_cert"):
        root_argv, stdin = root_flags(module)
        argv += root_argv
    result = run(module, argv, password=module.params.get("password"), stdin=stdin, ok_codes=(0,), dry_run=True)[1]
    module.exit_json(**result)


if __name__ == "__main__":
    main()
