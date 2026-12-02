const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const Razorpay = require('razorpay');
const crypto = require('crypto');
const Stripe = require('stripe');
const sqlite3 = require('sqlite3').verbose();
const path = require('path');

const app = express();
app.use(cors());

const stripe = new Stripe(process.env.STRIPE_SECRET_KEY || 'sk_test_placeholder');
const razorpay = new Razorpay({
  key_id: process.env.RAZORPAY_KEY_ID || 'rzp_test_placeholder',
  key_secret: process.env.RAZORPAY_KEY_SECRET || 'rzp_secret_placeholder',
});

const JWT_SECRET = process.env.JWT_SECRET || 'lumaroom_super_secret_key';
const WEBHOOK_SECRET_RAZORPAY = process.env.RAZORPAY_WEBHOOK_SECRET || 'rzp_webhook_secret';
const WEBHOOK_SECRET_STRIPE = process.env.STRIPE_WEBHOOK_SECRET || 'whsec_test_secret';

const PLANS = {
  weekly: { inr: 19900, usd: 499, days: 7 },
  monthly: { inr: 59900, usd: 999, days: 30 },
  annual: { inr: 499900, usd: 7999, days: 365 },
};

const db = new sqlite3.Database(path.join(__dirname, 'lumaroom.db'));
db.serialize(() => {
  db.run(`
    CREATE TABLE IF NOT EXISTS users (
      email TEXT PRIMARY KEY,
      name TEXT,
      isPro INTEGER DEFAULT 0,
      proUntil INTEGER DEFAULT 0,
      planId TEXT DEFAULT NULL,
      updatedAt INTEGER
    )
  `);
  db.run(`
    CREATE TABLE IF NOT EXISTS transactions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT,
      gateway TEXT,
      paymentId TEXT,
      planId TEXT,
      amount INTEGER,
      currency TEXT,
      status TEXT,
      createdAt INTEGER
    )
  `);
});

function getUser(email) {
  return new Promise((resolve, reject) => {
    db.get('SELECT * FROM users WHERE email = ?', [email], (err, row) => {
      if (err) return reject(err);
      resolve(row || null);
    });
  });
}

function upsertUser({ email, name, isPro, proUntil, planId }) {
  return new Promise((resolve, reject) => {
    const now = Date.now();
    db.run(
      `INSERT INTO users (email, name, isPro, proUntil, planId, updatedAt)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(email) DO UPDATE SET
         name = COALESCE(excluded.name, users.name),
         isPro = excluded.isPro,
         proUntil = excluded.proUntil,
         planId = COALESCE(excluded.planId, users.planId),
         updatedAt = excluded.updatedAt`,
      [email, name || email.split('@')[0], isPro ? 1 : 0, proUntil || 0, planId || null, now],
      (err) => (err ? reject(err) : resolve())
    );
  });
}

function logTransaction({ email, gateway, paymentId, planId, amount, currency, status }) {
  db.run(
    `INSERT INTO transactions (email, gateway, paymentId, planId, amount, currency, status, createdAt)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    [email, gateway, paymentId, planId, amount, currency, status, Date.now()]
  );
}

app.post('/api/webhooks/razorpay', express.raw({ type: 'application/json' }), async (req, res) => {
  const signature = req.headers['x-razorpay-signature'];
  const expected = crypto
    .createHmac('sha256', WEBHOOK_SECRET_RAZORPAY)
    .update(req.body)
    .digest('hex');

  if (!signature || expected !== signature) {
    return res.status(400).send('Invalid Razorpay webhook signature');
  }

  const event = JSON.parse(req.body.toString('utf8'));
  if (event.event === 'payment.captured') {
    const payment = event.payload.payment.entity;
    const email = payment.email || payment.notes?.email;
    const planId = payment.notes?.planId || 'monthly';
    if (email) {
      const days = PLANS[planId]?.days || 30;
      const proUntil = Date.now() + days * 86400000;
      await upsertUser({ email, isPro: true, proUntil, planId });
      logTransaction({
        email,
        gateway: 'razorpay',
        paymentId: payment.id,
        planId,
        amount: payment.amount,
        currency: payment.currency,
        status: 'captured',
      });
    }
  }
  res.json({ received: true });
});

app.post('/api/webhooks/stripe', express.raw({ type: 'application/json' }), async (req, res) => {
  const sig = req.headers['stripe-signature'];
  let event;
  try {
    event = stripe.webhooks.constructEvent(req.body, sig, WEBHOOK_SECRET_STRIPE);
  } catch (err) {
    return res.status(400).send(`Webhook Error: ${err.message}`);
  }

  if (event.type === 'checkout.session.completed') {
    const session = event.data.object;
    const email = session.customer_email || session.metadata?.email;
    const planId = session.metadata?.planId || 'monthly';
    if (email) {
      const days = PLANS[planId]?.days || 30;
      const proUntil = Date.now() + days * 86400000;
      await upsertUser({ email, isPro: true, proUntil, planId });
      logTransaction({
        email,
        gateway: 'stripe',
        paymentId: session.id,
        planId,
        amount: session.amount_total,
        currency: session.currency,
        status: 'paid',
      });
    }
  }
  res.json({ received: true });
});

app.use(express.json());

app.get('/api/health', (_req, res) => {
  res.json({ status: 'ok', service: 'lumaroom-pro-api' });
});

function authMiddleware(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Missing token' });
  try {
    req.auth = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired token' });
  }
}

app.post('/api/auth/login', async (req, res) => {
  const { email, name } = req.body;
  if (!email) return res.status(400).json({ error: 'Email required' });

  let user = await getUser(email);
  if (!user) {
    await upsertUser({ email, name: name || email.split('@')[0], isPro: false, proUntil: 0, planId: null });
    user = await getUser(email);
  }

  let isPro = Boolean(user.isPro);
  if (isPro && user.proUntil && Date.now() > Number(user.proUntil)) {
    isPro = false;
    await upsertUser({ email, name: user.name, isPro: false, proUntil: 0, planId: user.planId });
  }

  const normalizedUser = {
    email: user.email,
    name: user.name,
    isPro,
    proUntil: user.proUntil,
    planId: user.planId,
  };

  const token = jwt.sign({ email: normalizedUser.email }, JWT_SECRET, { expiresIn: '30d' });
  res.json({ token, user: normalizedUser });
});

app.get('/api/license/verify', authMiddleware, async (req, res) => {
  const user = await getUser(req.auth.email);
  if (!user) return res.status(404).json({ error: 'User not found' });

  let isPro = Boolean(user.isPro);
  if (isPro && user.proUntil && Date.now() > Number(user.proUntil)) {
    isPro = false;
    await upsertUser({ email: user.email, name: user.name, isPro: false, proUntil: 0, planId: user.planId });
  }

  res.json({
    user: {
      email: user.email,
      name: user.name,
      isPro,
      proUntil: user.proUntil,
      planId: user.planId,
    },
  });
});

app.post('/api/payments/razorpay/create-order', async (req, res) => {
  const { planId, email } = req.body;
  const plan = PLANS[planId];
  if (!plan) return res.status(400).json({ error: 'Invalid plan' });

  const order = await razorpay.orders.create({
    amount: plan.inr,
    currency: 'INR',
    receipt: `rcpt_${Date.now()}`,
    notes: { email: email || '', planId },
  });
  res.json(order);
});

app.post('/api/payments/razorpay/verify', async (req, res) => {
  const { email, planId, razorpay_order_id, razorpay_payment_id, razorpay_signature } = req.body;
  const body = `${razorpay_order_id}|${razorpay_payment_id}`;
  const expectedSignature = crypto
    .createHmac('sha256', process.env.RAZORPAY_KEY_SECRET || 'rzp_secret_placeholder')
    .update(body)
    .digest('hex');

  if (expectedSignature !== razorpay_signature) {
    return res.status(400).json({ error: 'Payment signature verification failed' });
  }

  const days = PLANS[planId]?.days || 30;
  const proUntil = Date.now() + days * 86400000;
  await upsertUser({ email, isPro: true, proUntil, planId });
  logTransaction({
    email,
    gateway: 'razorpay',
    paymentId: razorpay_payment_id,
    planId,
    amount: PLANS[planId]?.inr || 0,
    currency: 'INR',
    status: 'verified',
  });

  const updated = await getUser(email);
  res.json({ success: true, user: { ...updated, isPro: Boolean(updated.isPro) } });
});

app.post('/api/payments/stripe/create-session', async (req, res) => {
  const { email, planId } = req.body;
  const plan = PLANS[planId] || PLANS.monthly;
  const session = await stripe.checkout.sessions.create({
    payment_method_types: ['card'],
    customer_email: email,
    metadata: { email: email || '', planId },
    line_items: [{
      price_data: {
        currency: 'usd',
        product_data: { name: `LumaRoom Pro (${planId.toUpperCase()})` },
        unit_amount: plan.usd,
      },
      quantity: 1,
    }],
    mode: 'payment',
    success_url: 'http://localhost:5173/?payment=success',
    cancel_url: 'http://localhost:5173/?payment=cancel',
  });
  res.json({ url: session.url });
});

const PORT = process.env.PORT || 4000;
app.listen(PORT, () => console.log(`LumaRoom Pro Backend running on http://localhost:${PORT}`));
