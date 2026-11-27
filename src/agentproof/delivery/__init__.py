"""Engagement workflow and report delivery.

Owner role: DeliveryLead

:class:`Engagement` is a state machine whose transitions are guarded by the
human approval gates. :func:`render_markdown` / :func:`render_html` produce
the client report from a run bundle. The lab produces *drafts* only; nothing
is ever sent.
"""

from agentproof.delivery.workflow import STATES, TRANSITIONS, Engagement, InvalidTransition
from agentproof.delivery.report import render_html, render_markdown, client_message_draft

__all__ = ["STATES", "TRANSITIONS", "Engagement", "InvalidTransition",
           "render_html", "render_markdown", "client_message_draft"]
