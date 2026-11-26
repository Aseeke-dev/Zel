-- Create a dedicated database for automated integration tests so running
-- `go test` never wipes or pollutes your local development data.
CREATE DATABASE zel_test;