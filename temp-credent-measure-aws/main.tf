############################################
# Break-Glass Observability Lake — MVP infra
# CloudTrail -> Kinesis Firehose -> Glue (JSON->Parquet) -> S3 -> Athena
############################################

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

variable "environment" {
  default = "mvp"
}

variable "account_id" {
  type = string
}

variable "region" {
  default = "us-east-1"
}

############################################
# S3 — Observability Lake
############################################

resource "aws_s3_bucket" "lake" {
  bucket = "sre-toil-observability-lake-${var.environment}"
}

resource "aws_s3_bucket_lifecycle_configuration" "lake" {
  bucket = aws_s3_bucket.lake.id

  rule {
    id     = "raw-to-ia-to-glacier"
    status = "Enabled"

    filter {
      prefix = "raw/"
    }

    transition {
      days          = 30
      storage_class = "STANDARD_IA"
    }

    transition {
      days          = 90
      storage_class = "GLACIER"
    }
  }

  # Parquet partitioned data stays hot longer, it's what Athena/QuickSight hit daily
  rule {
    id     = "parquet-retention"
    status = "Enabled"

    filter {
      prefix = "toil-events/"
    }

    transition {
      days          = 180
      storage_class = "STANDARD_IA"
    }
  }
}

resource "aws_s3_bucket" "athena_results" {
  bucket = "sre-toil-athena-results-${var.environment}"
}

############################################
# Glue — schema for the "human-driven" event table
############################################

resource "aws_glue_catalog_database" "toil" {
  name = "sre_toil_${var.environment}"
}

resource "aws_glue_catalog_table" "toil_events" {
  name          = "toil_events"
  database_name = aws_glue_catalog_database.toil.name

  table_type = "EXTERNAL_TABLE"

  parameters = {
    "classification"      = "parquet"
    "parquet.compression" = "SNAPPY"
  }

  storage_descriptor {
    location      = "s3://${aws_s3_bucket.lake.id}/toil-events/"
    input_format  = "org.apache.hadoop.hive.ql.io.parquet.MapredParquetInputFormat"
    output_format = "org.apache.hadoop.hive.ql.io.parquet.MapredParquetOutputFormat"

    ser_de_info {
      serialization_library = "org.apache.hadoop.hive.ql.io.parquet.serde.ParquetHiveSerDe"
    }

    columns {
      name = "eventtime"
      type = "string"
    }
    columns {
      name = "eventsource"
      type = "string"
    }
    columns {
      name = "eventname"
      type = "string"
    }
    columns {
      name = "awsregion"
      type = "string"
    }
    columns {
      name = "sourceipaddress"
      type = "string"
    }
    columns {
      name = "useridentity"
      type = "struct<type:string,principalid:string,arn:string,accountid:string,sessioncontext:struct<sessionissuer:struct<type:string,principalid:string,arn:string,accountid:string,username:string>,attributes:struct<mfaauthenticated:string,creationdate:string>>>"
    }
    # This is the "killer metric" column: the transitive session tag lands
    # inside requestParameters/CloudTrail's sessionIssuer tags and is
    # normalized here by the Firehose transformation Lambda.
    columns {
      name = "ticketid"
      type = "string"
    }
    columns {
      name = "requestparameters"
      type = "string"
    }
    columns {
      name = "errorcode"
      type = "string"
    }
  }

  partition_keys {
    name = "year"
    type = "string"
  }
  partition_keys {
    name = "month"
    type = "string"
  }
  partition_keys {
    name = "day"
    type = "string"
  }
}

############################################
# Kinesis Data Firehose — CloudTrail -> Parquet -> S3
############################################

resource "aws_iam_role" "firehose" {
  name = "sre-toil-firehose-role-${var.environment}"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "firehose.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "firehose" {
  name = "firehose-lake-access"
  role = aws_iam_role.firehose.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "s3:AbortMultipartUpload",
          "s3:GetBucketLocation",
          "s3:GetObject",
          "s3:ListBucket",
          "s3:ListBucketMultipartUploads",
          "s3:PutObject"
        ]
        Resource = [
          aws_s3_bucket.lake.arn,
          "${aws_s3_bucket.lake.arn}/*"
        ]
      },
      {
        Effect = "Allow"
        Action = [
          "glue:GetTable",
          "glue:GetTableVersion",
          "glue:GetTableVersions"
        ]
        Resource = "*"
      },
      {
        Effect   = "Allow"
        Action   = ["lambda:InvokeFunction"]
        Resource = aws_lambda_function.ticket_tag_extractor.arn
      }
    ]
  })
}

# Small transform Lambda: pulls the TicketID out of the session-tag
# structure in each CloudTrail record and flattens it into a top-level
# column, so Athena queries stay a plain WHERE ticketid IS NOT NULL.
resource "aws_lambda_function" "ticket_tag_extractor" {
  function_name = "sre-toil-ticket-tag-extractor-${var.environment}"
  runtime       = "python3.12"
  handler       = "index.handler"
  filename      = "ticket_tag_extractor.zip"
  role          = aws_iam_role.transform_lambda.arn
  timeout       = 60
}

resource "aws_iam_role" "transform_lambda" {
  name = "sre-toil-transform-lambda-role-${var.environment}"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "transform_lambda_basic" {
  role       = aws_iam_role.transform_lambda.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_kinesis_firehose_delivery_stream" "toil_events" {
  name        = "sre-toil-events-${var.environment}"
  destination = "extended_s3"

  extended_s3_configuration {
    role_arn   = aws_iam_role.firehose.arn
    bucket_arn = aws_s3_bucket.lake.arn
    prefix     = "toil-events/year=!{partitionKeyFromQuery:year}/month=!{partitionKeyFromQuery:month}/day=!{partitionKeyFromQuery:day}/"
    error_output_prefix = "toil-events-errors/"

    buffering_size     = 64
    buffering_interval  = 300 # 5 min buffer trades a little latency for far cheaper, larger Parquet files

    dynamic_partitioning_configuration {
      enabled = true
    }

    processing_configuration {
      enabled = true

      processors {
        type = "Lambda"

        parameters {
          parameter_name  = "LambdaArn"
          parameter_value = aws_lambda_function.ticket_tag_extractor.arn
        }
      }

      processors {
        type = "MetadataExtraction"

        parameters {
          parameter_name  = "MetadataExtractionQuery"
          parameter_value = "{year:.eventTime | strftime(\"%Y\"), month:.eventTime | strftime(\"%m\"), day:.eventTime | strftime(\"%d\")}"
        }

        parameters {
          parameter_name  = "JsonParsingEngine"
          parameter_value = "JQ-1.6"
        }
      }
    }

    data_format_conversion_configuration {
      enabled = true

      input_format_configuration {
        deserializer {
          hive_json_ser_de {}
        }
      }

      output_format_configuration {
        serializer {
          parquet_ser_de {
            compression = "SNAPPY"
          }
        }
      }

      schema_configuration {
        database_name = aws_glue_catalog_database.toil.name
        table_name    = aws_glue_catalog_table.toil_events.name
        role_arn      = aws_iam_role.firehose.arn
      }
    }
  }
}

############################################
# Athena — analysis layer
############################################

resource "aws_athena_workgroup" "toil" {
  name = "sre-toil-analysis-${var.environment}"

  configuration {
    enforce_workgroup_configuration    = true
    publish_cloudwatch_metrics_enabled = true

    result_configuration {
      output_location = "s3://${aws_s3_bucket.athena_results.id}/results/"
    }
  }
}

output "lake_bucket" {
  value = aws_s3_bucket.lake.id
}

output "glue_table" {
  value = "${aws_glue_catalog_database.toil.name}.${aws_glue_catalog_table.toil_events.name}"
}
