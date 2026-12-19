cd /opt/app
git pull
./deploy.sh production
docker compose up -d
kubectl get pods -n {{SERVICE}}
aws s3 ls s3://{{BUCKET_BACKUPS}}/
psql -h {{DB_PRIMARY}}.{{INTERNAL_DOMAIN}} -U {{APP_USER}} {{DB_NAME}}
ssh {{DEPLOY_USER}}@{{CI}}.{{INTERNAL_DOMAIN}}
cat ~/.aws/credentials
