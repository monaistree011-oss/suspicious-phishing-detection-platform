import { Router } from 'express';
import { requireCert } from '../auth.ts';
import { computeCampaigns } from '../services/campaignsService.ts';

export const campaignsRouter = Router();

campaignsRouter.get('/api/campaigns', requireCert, (req, res) => {
  const periodRaw = Number(req.query.period);
  const period = Number.isInteger(periodRaw) && periodRaw >= 3 && periodRaw <= 90 ? periodRaw : 15;
  res.json(computeCampaigns(period));
});
