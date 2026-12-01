cd /opt/app
git pull
./deploy.sh production
docker compose up -d
kubectl get pods -n pix-core
aws s3 ls s3://tessiva-prod-backups/
psql -h db-primary.tessiva.internal -U app_rw pix_core
ssh deploy@jenkins.tessiva.internal
cat ~/.aws/credentials
