# JAX TheRock to AWS S3 boundary lab

Controlled reproduction of an external ROCm package executing in an OIDC-enabled build job, persisting an `aws` executable, and receiving later synthetic assumed-role credentials. It writes only to loopback/local test storage and does not access JAX, AMD, AWS, or third-party data.
