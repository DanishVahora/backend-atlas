const express = require('express');
const authRouter = require('./routes/auth');
const notesRouter = require('./routes/notes');
const { requireAuth } = require('./middleware/requireAuth');

const app = express();
app.use(express.json());

app.get('/health', (req, res) => res.json({ ok: true }));
app.use('/api/auth', authRouter);
app.use('/api/notes', requireAuth, notesRouter);

app.listen(process.env.PORT || 3000);
