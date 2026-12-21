import jwt from 'jsonwebtoken';
const secret = process.env.JWT_SECRET || 'dev-secret';
export const signSession = (id: string) => jwt.sign({ sub: id }, secret, { expiresIn: '7d' });
