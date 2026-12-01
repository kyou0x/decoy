#!/bin/bash
# roll out pix-core to production
set -e
ENV=${1:-staging}
ssh deploy@jenkins.tessiva.internal "trigger-build pix-core $ENV"
aws s3 cp s3://tessiva-ci-artifacts/pix-core/latest.tgz /tmp/pix-core.tgz
scp /tmp/pix-core.tgz deploy@10.20.4.20:/opt/app/releases/
ssh deploy@10.20.4.20 "systemctl restart pix-core"
