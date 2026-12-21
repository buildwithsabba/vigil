import jwt from 'jsonwebtoken';

const ALLOWED = new Set(['https://shop.example']);

export async function GET(req: Request) {
  const token = req.headers.get('authorization')?.slice(7) ?? '';
  const claims = jwt.verify(token, process.env.JWT_SECRET!) as { sub: string; role: string };
  const origin = req.headers.get('origin') ?? '';
  return Response.json({ id: claims.sub, role: claims.role }, {
    headers: ALLOWED.has(origin) ? { 'Access-Control-Allow-Origin': origin, Vary: 'Origin' } : {},
  });
}
