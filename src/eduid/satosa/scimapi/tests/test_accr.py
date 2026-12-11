from typing import Any

import pytest
from satosa.context import Context
from satosa.exception import SATOSAConfigurationError
from satosa.internal import InternalData
from satosa.state import State

from eduid.satosa.scimapi.accr import request

MFA = "https://refeds.org/profile/mfa"
SFA = "https://refeds.org/profile/sfa"
PPT = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"
MS_MFA = "http://schemas.microsoft.com/claims/multipleauthn"


def _make_request(config: dict[str, Any]) -> request:
    plugin = request(config, {}, name="accrRequest", base_url="https://satosa.example.org")
    # SATOSA sets `next` when chaining plugins; a standalone plugin needs a pass-through
    plugin.next = lambda context, data: data
    return plugin


def _run(plugin: request, requested: list[str], frontend: str) -> State:
    """Run the plugin for a request and return the resulting SATOSA state."""
    state = State()
    context = Context()
    context.state = state
    context.target_frontend = frontend
    context.decorate(Context.KEY_AUTHN_CONTEXT_CLASS_REF, requested)
    plugin.process(context, InternalData())
    return state


class TestPerIdpConfig:
    config: dict[str, Any] = {  # noqa: RUF012
        "supported_accr_sorted_by_prio": {
            "default": [SFA, PPT],
            "SunetIDP": [MFA, SFA, PPT],
        },
        "lowest_accepted_accr_for_virtual_idp": {"SunetIDP": MFA},
        "internal_accr_rewrite_map": {
            "SunetIDP": {},
            "default": {MFA: MS_MFA},
        },
    }

    def test_default_supported_accrs(self) -> None:
        plugin = _make_request(self.config)
        state = _run(plugin, [SFA, MFA], "Other")
        # MFA is not supported for the default IdP and is dropped
        assert state["requested_accr"] == [SFA]
        assert state["supported_accr_sorted_by_prio"] == [SFA, PPT]

    def test_idp_specific_supported_accrs(self) -> None:
        plugin = _make_request(self.config)
        state = _run(plugin, [MFA], "SunetIDP")
        assert state["requested_accr"] == [MFA]
        assert state["supported_accr_sorted_by_prio"] == [MFA, SFA, PPT]

    def test_empty_idp_entry_overrides_default_rewrite_map(self) -> None:
        plugin = _make_request(self.config)
        state = _run(plugin, [MFA], "SunetIDP")
        assert state.get("internal_accr_rewrite_map") is None
        assert state[Context.KEY_TARGET_AUTHN_CONTEXT_CLASS_REF] == [MFA]

    def test_default_rewrite_map_used_for_other_idps(self) -> None:
        config = {**self.config, "supported_accr_sorted_by_prio": {"default": [MFA, SFA]}}
        plugin = _make_request(config)
        state = _run(plugin, [MFA], "Other")
        assert state[Context.KEY_TARGET_AUTHN_CONTEXT_CLASS_REF] == [MS_MFA]

    def test_minimum_accr_validated_against_idp_supported_list(self) -> None:
        config = {**self.config, "lowest_accepted_accr_for_virtual_idp": {"Other": MFA}}
        with pytest.raises(SATOSAConfigurationError):
            _make_request(config)
