"""Renders a one-line report from a template string with Jinja."""
from jinja2 import Environment


def render_report(template_text: str, user: dict) -> str:
    env = Environment()
    return env.from_string(template_text).render(user=user)
