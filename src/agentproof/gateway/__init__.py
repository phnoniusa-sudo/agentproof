"""Zero-trust tool gateway.

Owner role: GatewayWarden

Every tool call an agent makes passes through :class:`ToolGateway`. The
decision is ``deny`` unless *all* of the following hold: the agent and tool
are registered and active, the agent is bound to the tool, the tenant matches,
the call is inside the scope manifest, its arguments pass content checks, and
the kill switch is off. Write actions additionally need a human approval;
``execute``/``network`` actions are always denied (gate G3).
"""

from agentproof.gateway.policy import POLICY_VERSION, ToolCall, ToolGateway, check_arguments

__all__ = ["POLICY_VERSION", "ToolCall", "ToolGateway", "check_arguments"]
