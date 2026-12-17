"""Independent reviewer in a disposable generated organization."""
import secrets
from uuid import uuid4

from gabriel.identity.hunt_playbooks import manifest


def approve_generated_hunts(service,org,owner,*plans):
    name='lab-reviewer-'+uuid4().hex
    password=secrets.token_urlsafe(32)
    service.create_member(owner,name,password,'admin')
    reviewer=service.login(org,name,password).token
    try:
        for plan_id in plans:
            plan=manifest(plan_id)
            service.review_hunt_playbook(reviewer,plan_id,plan['version'],'approved',
                'Review generated lab events with the bounded local rules for this snapshot.')
    finally:
        service.logout(reviewer)
