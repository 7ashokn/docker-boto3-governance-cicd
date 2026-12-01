import os
import boto3
from botocore.exceptions import ClientError

ENDPOINT = os.getenv("AWS_ENDPOINT_URL", "http://localhost:4566")
REGION = "ap-south-1"

s3 = boto3.client(
    "s3",
    endpoint_url=ENDPOINT,
    region_name=REGION,
    aws_access_key_id="test",
    aws_secret_access_key="test"
)
ec2 = boto3.client(
    "ec2",
    endpoint_url=ENDPOINT,
    region_name=REGION,
    aws_access_key_id="test",
    aws_secret_access_key="test"
)

def setup_mock_resources():
    s3.create_bucket(
        Bucket="act-prod-logs-bucket",
        CreateBucketConfiguration={"LocationConstraint": REGION}
    )
    ec2.run_instances(
        ImageId="ami-12345678",
        MinCount=1,
        MaxCount=1,
        InstanceType="t3.micro"
    )

def enforce_s3_encryption():
    buckets = s3.list_buckets().get("Buckets", [])
    for b in buckets:
        name = b["Name"]
        try:
            s3.get_bucket_encryption(Bucket=name)
            print(f"[COMPLIANT] S3 Bucket '{name}' already encrypted.")
        except ClientError:
            s3.put_bucket_encryption(
                Bucket=name,
                ServerSideEncryptionConfiguration={
                    "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
                }
            )
            print(f"[REMEDIATED] Enabled AES256 encryption on S3 Bucket '{name}'.")

def audit_ec2_tags():
    reservations = ec2.describe_instances().get("Reservations", [])
    for res in reservations:
        for inst in res["Instances"]:
            tags = {t["Key"]: t["Value"] for t in inst.get("Tags", [])}
            if "Environment" not in tags:
                print(f"[COST ALERT] EC2 Instance {inst['InstanceId']} is missing required 'Environment' tag!")

if __name__ == "__main__":
    setup_mock_resources()
    enforce_s3_encryption()
    audit_ec2_tags()
