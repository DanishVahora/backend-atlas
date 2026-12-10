const express = require('express');
const { PrismaClient } = require('@prisma/client');

const prisma = new PrismaClient();
const router = express.Router();

router.get('/', async (req, res) => {
  res.json(await prisma.note.findMany({ where: { authorId: req.user.id }, orderBy: { createdAt: 'desc' } }));
});

router.post('/', async (req, res) => {
  const note = await prisma.note.create({ data: { body: req.body.body, authorId: req.user.id } });
  res.status(201).json(note);
});

router.delete('/:id', async (req, res) => {
  await prisma.note.deleteMany({ where: { id: Number(req.params.id), authorId: req.user.id } });
  res.status(204).end();
});

module.exports = router;
