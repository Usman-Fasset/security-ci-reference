// REMEDIATED: secrets are read from the environment, never hardcoded.
// Copy .env.example to .env (gitignored) and provide real values.

function required(name: string): string {
  const value = process.env[name];
  if (!value) {
    throw new Error(`Missing required environment variable: ${name}`);
  }
  return value;
}

export const awsConfig = {
  region: process.env.AWS_REGION ?? 'us-east-1',
  accessKeyId: required('AWS_ACCESS_KEY_ID'),
  secretAccessKey: required('AWS_SECRET_ACCESS_KEY'),
};

export const githubToken = required('GITHUB_TOKEN');
