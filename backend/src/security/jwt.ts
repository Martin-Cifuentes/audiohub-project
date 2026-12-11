import { importPKCS8, importSPKI, jwtVerify, SignJWT, type KeyLike } from 'jose';

export interface UserTokenClaims {
  sub: string;
  role: 'user' | 'admin';
  mid: string;
  sid: string;
  sub_exp: number;
  exp: number;
  iat: number;
}

export interface AdminTokenClaims {
  sub: string;
  role: 'admin';
  mfa: true;
  exp: number;
  iat: number;
}

export function computeUserTokenExp(
  nowSeconds: number,
  offlineGraceDays: number,
  subscriptionExpiresAt: Date
): { exp: number; ttlSeconds: number; subExp: number } {
  const graceExp = nowSeconds + offlineGraceDays * 86400;
  const subExp = Math.floor(subscriptionExpiresAt.getTime() / 1000);
  const exp = Math.min(graceExp, subExp);
  const ttlSeconds = Math.max(0, exp - nowSeconds);
  return { exp, ttlSeconds, subExp };
}

export class JwtService {
  private privateKeyPromise: Promise<KeyLike>;
  private publicKeyPromise: Promise<KeyLike>;

  constructor(
    privateKeyPem: string,
    publicKeyPem: string,
    private readonly issuer: string,
    private readonly audience: string
  ) {
    this.privateKeyPromise = importPKCS8(privateKeyPem, 'EdDSA');
    this.publicKeyPromise = importSPKI(publicKeyPem, 'EdDSA');
  }

  async signUserToken(params: {
    userId: string;
    role: 'user' | 'admin';
    machineIdHash: string;
    sessionId: string;
    subscriptionExpiresAt: Date;
    offlineGraceDays: number;
    nowSeconds?: number;
  }): Promise<{ token: string; exp: number; ttlSeconds: number; serverTime: number }> {
    const nowSeconds = params.nowSeconds ?? Math.floor(Date.now() / 1000);
    const { exp, ttlSeconds, subExp } = computeUserTokenExp(
      nowSeconds,
      params.offlineGraceDays,
      params.subscriptionExpiresAt
    );

    const privateKey = await this.privateKeyPromise;
    const token = await new SignJWT({
      role: params.role,
      mid: params.machineIdHash,
      sid: params.sessionId,
      sub_exp: subExp,
    })
      .setProtectedHeader({ alg: 'EdDSA', typ: 'JWT' })
      .setSubject(params.userId)
      .setIssuer(this.issuer)
      .setAudience(this.audience)
      .setIssuedAt(nowSeconds)
      .setExpirationTime(exp)
      .sign(privateKey);

    return { token, exp, ttlSeconds, serverTime: nowSeconds };
  }

  async signAdminToken(params: {
    adminId: string;
    ttlSeconds: number;
    nowSeconds?: number;
  }): Promise<{ token: string; exp: number; serverTime: number }> {
    const nowSeconds = params.nowSeconds ?? Math.floor(Date.now() / 1000);
    const exp = nowSeconds + params.ttlSeconds;
    const privateKey = await this.privateKeyPromise;

    const token = await new SignJWT({
      role: 'admin',
      mfa: true,
    })
      .setProtectedHeader({ alg: 'EdDSA', typ: 'JWT' })
      .setSubject(params.adminId)
      .setIssuer(this.issuer)
      .setAudience(this.audience)
      .setIssuedAt(nowSeconds)
      .setExpirationTime(exp)
      .sign(privateKey);

    return { token, exp, serverTime: nowSeconds };
  }

  async verifyToken<T extends UserTokenClaims | AdminTokenClaims>(
    token: string
  ): Promise<T> {
    const publicKey = await this.publicKeyPromise;
    const { payload } = await jwtVerify(token, publicKey, {
      algorithms: ['EdDSA'],
      issuer: this.issuer,
      audience: this.audience,
    });
    return payload as unknown as T;
  }
}
