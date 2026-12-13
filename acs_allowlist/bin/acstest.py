#!/usr/bin/env python
"""| acstest [stack=<name>|auto] [feature=<name>] [try_session_key=<bool>]

Step-by-step connectivity test from this search head to the Splunk Cloud
Admin Config Service, executed with the identity of the user running the search.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))

import acs_core  # noqa: E402
from acs_splunk import user_context  # noqa: E402
from splunklib.searchcommands import (  # noqa: E402
    Configuration, GeneratingCommand, Option, dispatch, validators)


@Configuration(distributed=False)
class AcsTestCommand(GeneratingCommand):
    stack = Option(require=False, default="auto",
                   doc="ACS stack name, or 'auto' to use acs_allowlist.conf / auto-detect.")
    feature = Option(require=False, default="search-api",
                     doc="Feature whose allow list is read as part of the test.")
    try_session_key = Option(require=False, default=False, validate=validators.Boolean(),
                             doc="Also try ACS with the raw splunkd session key (diagnostic).")

    def generate(self):
        splunkd, username, session_key = user_context(self)
        rows = acs_core.run_connectivity_test(
            splunkd, username, acs_core.load_settings(),
            stack_arg=self.stack, feature=self.feature,
            session_key=session_key, try_session_key=self.try_session_key)
        for row in rows:
            yield row


dispatch(AcsTestCommand, sys.argv, sys.stdin, sys.stdout, __name__)
