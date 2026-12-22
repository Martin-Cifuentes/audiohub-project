import { GetObjectCommand, S3Client } from '@aws-sdk/client-s3';
import { getSignedUrl } from '@aws-sdk/s3-request-presigner';
import type { AppEnv } from '../config/env.js';
import { AppError } from '../errors/AppError.js';

export interface PresignedUrlProvider {
  readonly ttlSeconds: number;
  getDownloadUrl(objectKey: string): Promise<string>;
}

export class R2StorageService implements PresignedUrlProvider {
  private readonly client: S3Client | null;
  private readonly bucketName: string;
  public readonly ttlSeconds: number;

  constructor(env: AppEnv) {
    this.bucketName = env.R2_BUCKET_NAME;
    this.ttlSeconds = env.R2_PRESIGNED_TTL_SECONDS;

    if (env.R2_ACCOUNT_ID && env.R2_ACCESS_KEY_ID && env.R2_SECRET_ACCESS_KEY) {
      this.client = new S3Client({
        region: 'auto',
        endpoint: `https://${env.R2_ACCOUNT_ID}.r2.cloudflarestorage.com`,
        credentials: {
          accessKeyId: env.R2_ACCESS_KEY_ID,
          secretAccessKey: env.R2_SECRET_ACCESS_KEY,
        },
      });
    } else {
      this.client = null;
    }
  }

  async getDownloadUrl(objectKey: string): Promise<string> {
    if (!this.client) {
      throw new AppError(
        503,
        'R2_NOT_CONFIGURED',
        'El almacenamiento Cloudflare R2 no está configurado en el servidor.'
      );
    }

    const command = new GetObjectCommand({
      Bucket: this.bucketName,
      Key: objectKey,
    });

    return getSignedUrl(this.client, command, {
      expiresIn: this.ttlSeconds,
    });
  }
}
