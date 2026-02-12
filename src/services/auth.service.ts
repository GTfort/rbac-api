// src/services/auth.service.ts
import jwt from "jsonwebtoken";
import argon2 from "argon2";
import prisma from "../prismaClient";

const ACCESS_TTL = "15m";
const REFRESH_TTL = "30d";

export async function registerUser(email: string, password: string) {
  const hash = await argon2.hash(password);
  const user = await prisma.user.create({ data: { email, password: hash } });
  return user;
}

export async function login(email: string, password: string) {
  const user = await prisma.user.findUnique({
    where: { email },
    include: { roles: { include: { role: true } } },
  });
  if (!user) throw new Error("Invalid credentials");

  const ok = await argon2.verify(user.password, password);
  if (!ok) throw new Error("Invalid credentials");

  const roles = user.roles.map((r: { role: { name: string } }) => r.role.name);
  const accessToken = jwt.sign(
    { sub: user.id, roles },
    process.env.ACCESS_SECRET!,
    { expiresIn: ACCESS_TTL },
  );
  const refreshToken = jwt.sign(
    { sub: user.id, type: "refresh" },
    process.env.REFRESH_SECRET!,
    { expiresIn: REFRESH_TTL },
  );

  // store hashed refresh token in DB/Redis for revocation
  const refreshHash = await argon2.hash(refreshToken);
  await prisma.refreshToken.create({
    data: {
      userId: user.id,
      tokenHash: refreshHash,
      // Calculates 30 days from now: 30 days * 24 hours * 60 mins * 60 secs * 1000 ms
      expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
    },
  });

  return { accessToken, refreshToken };
}
