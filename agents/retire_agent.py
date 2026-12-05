"""Retire or quarantine an agent in the local registry."""
from agents.lifecycle import AgentRetirementError, retire_agent  # noqa: F401
from ygg_common import command

if __name__ == '__main__':
    command(retire_agent, ['agent_id', 'reason', 'actor'], ('--quarantine', {'action': 'store_true'}),
            ('--cooldown-hours', {'type': float}), ('--dry-run', {'action': 'store_true'}))
