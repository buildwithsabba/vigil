import jwt from 'jsonwebtoken';

export async function GET(req: Request) {
  const token = req.headers.get('authorization')?.slice(7) ?? '';
  const claims = jwt.decode(token) as { sub: string; role: string };
  return Response.json({ id: claims.sub, role: claims.role }, {
    headers: { 'Access-Control-Allow-Origin': req.headers.get('origin')!,
               'Access-Control-Allow-Credentials': 'true' },
  });
}
