"""Glue between splunklib search commands and acs_core."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))

from splunklib import binding  # noqa: E402


class SplunklibAdapter(object):
    """Exposes request(method, path, params) -> (status, body_text) over a
    splunklib Service that is authenticated with the *calling user's* session key."""

    def __init__(self, service):
        self.service = service

    def request(self, method, path, params):
        call = {"GET": self.service.get, "POST": self.service.post,
                "DELETE": self.service.delete}[method]
        try:
            resp = call(path, **params)
            return resp.status, resp.body.read().decode("utf-8", "replace")
        except binding.HTTPError as err:
            body = err.body
            if isinstance(body, bytes):
                body = body.decode("utf-8", "replace")
            return err.status, body or str(err)


def user_context(command):
    """Return (adapter, username, session_key) for the user running the search."""
    info = command._metadata.searchinfo
    return SplunklibAdapter(command.service), info.username, info.session_key
