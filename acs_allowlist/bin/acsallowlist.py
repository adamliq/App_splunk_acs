#!/usr/bin/env python
"""| acsallowlist [stack=<name>|auto] [feature=all|<name>[,<name>...]] [ip_version=4|6|both]

Lists IP allow list subnets from the Admin Config Service using the identity
of the user running the search.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))

import acs_core  # noqa: E402
from acs_splunk import user_context  # noqa: E402
from splunklib.searchcommands import (  # noqa: E402
    Configuration, GeneratingCommand, Option, dispatch, validators)


@Configuration(distributed=False)
class AcsAllowlistCommand(GeneratingCommand):
    stack = Option(require=False, default="auto")
    feature = Option(require=False, default="all")
    ip_version = Option(require=False, default="both",
                        validate=validators.Set("4", "6", "both"))

    def generate(self):
        splunkd, username, _ = user_context(self)
        try:
            for row in acs_core.fetch_allowlists(
                    splunkd, username, acs_core.load_settings(),
                    stack_arg=self.stack, features=self.feature,
                    ip_version=self.ip_version):
                yield row
        except acs_core.SplunkdError as err:
            yield {"feature": "", "ip_version": "", "subnet": "", "status": "FAIL",
                   "message": "Could not create an ephemeral token for %s: %s" % (username, err)}


dispatch(AcsAllowlistCommand, sys.argv, sys.stdin, sys.stdout, __name__)
