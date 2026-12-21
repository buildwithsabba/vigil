import jwt from 'jsonwebtoken';
const secret = process.env.JWT_SECRET;
if (!secret) throw new Error('JWT_SECRET is not set');
export const signSession = (id: string) => jwt.sign({ sub: id }, secret, { expiresIn: '7d' });
