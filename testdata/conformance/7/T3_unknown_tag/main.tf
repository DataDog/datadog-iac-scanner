# A tag read from an unknown arn: the plan has every tag of the topic unknown.
resource "aws_s3_bucket" "b" {
  bucket = "conf-bucket"
}

resource "aws_sns_topic" "t" {
  name = "conf-topic"
  tags = { Bucket = aws_s3_bucket.b.arn, Name = "topic" }
}
