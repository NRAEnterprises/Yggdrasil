"""Promote a pending agent in the local registry."""
from agents.lifecycle import AgentLifecycleError, promote_agent  # noqa: F401
from ygg_common import command

if __name__ == '__main__':
    command(promote_agent, ['agent_id', 'actor'], ('--dry-run', {'action': 'store_true'}))
