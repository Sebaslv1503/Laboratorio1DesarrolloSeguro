import { db } from '../../lib/db';

export default async function handler(req, res) {
  const rows = await db.query(`SELECT * FROM items WHERE name = '${req.query.name}'`);
  res.status(200).json(rows);
}
