#!/bin/bash
# roll out {{SERVICE}} to production
set -e
ENV=${1:-staging}
ssh {{DEPLOY_USER}}@{{CI}}.{{INTERNAL_DOMAIN}} "trigger-build {{SERVICE}} $ENV"
aws s3 cp s3://{{BUCKET_ARTIFACTS}}/{{SERVICE}}/latest.tgz /tmp/{{SERVICE}}.tgz
scp /tmp/{{SERVICE}}.tgz {{DEPLOY_USER}}@{{DB_PRIMARY_IP}}:/opt/app/releases/
ssh {{DEPLOY_USER}}@{{DB_PRIMARY_IP}} "systemctl restart {{SERVICE}}"
