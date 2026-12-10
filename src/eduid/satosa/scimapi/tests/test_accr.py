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
    return request(config, {}, None)


def _run(plugin: request, requested: list[str], frontend: str) -> Context:
    context = Context()
    context.state = State()
    context.target_frontend = frontend
    context.decorate(Context.KEY_AUTHN_CONTEXT_CLASS_REF, requested)
    plugin.process(context, InternalData())
    return context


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
        context = _run(plugin, [SFA, MFA], "Other")
        # MFA is not supported for the default IdP and is dropped
        assert context.state["requested_accr"] == [SFA]
        assert context.state["supported_accr_sorted_by_prio"] == [SFA, PPT]

    def test_idp_specific_supported_accrs(self) -> None:
        plugin = _make_request(self.config)
        context = _run(plugin, [MFA], "SunetIDP")
        assert context.state["requested_accr"] == [MFA]
        assert context.state["supported_accr_sorted_by_prio"] == [MFA, SFA, PPT]

    def test_empty_idp_entry_overrides_default_rewrite_map(self) -> None:
        plugin = _make_request(self.config)
        context = _run(plugin, [MFA], "SunetIDP")
        assert "internal_accr_rewrite_map" not in context.state
        assert context.state[Context.KEY_TARGET_AUTHN_CONTEXT_CLASS_REF] == [MFA]

    def test_default_rewrite_map_used_for_other_idps(self) -> None:
        config = {**self.config, "supported_accr_sorted_by_prio": {"default": [MFA, SFA]}}
        plugin = _make_request(config)
        context = _run(plugin, [MFA], "Other")
        assert context.state[Context.KEY_TARGET_AUTHN_CONTEXT_CLASS_REF] == [MS_MFA]

    def test_minimum_accr_validated_against_idp_supported_list(self) -> None:
        config = {**self.config, "lowest_accepted_accr_for_virtual_idp": {"Other": MFA}}
        with pytest.raises(SATOSAConfigurationError):
            _make_request(config)
