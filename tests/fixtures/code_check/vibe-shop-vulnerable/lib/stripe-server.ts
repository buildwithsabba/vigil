import Stripe from 'stripe';
// TODO move to env
export const stripe = new Stripe('{{stripe_live}}');
