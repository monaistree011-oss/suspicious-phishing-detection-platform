import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import cookieParser from 'cookie-parser';
import express from 'express';
import { settings } from './server/config.ts';
import { authRouter } from './server/routes/auth.ts';
import { campaignsRouter } from './server/routes/campaigns.ts';
import { dashboardRouter } from './server/routes/dashboard.ts';
import { detectionRouter } from './server/routes/detection.ts';
import { investigationRouter } from './server/routes/investigation.ts';
import { iocsRouter } from './server/routes/iocs.ts';
import { monitoringRouter } from './server/routes/monitoring.ts';
import { multimodalRouter } from './server/routes/multimodal.ts';
import { submissionsRouter } from './server/routes/submissions.ts';
import { initMonitoringSocket } from './server/services/monitoring.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = 3000;
const HOST = '0.0.0.0';

async function startServer() {
  const app = express();
  const httpServer = http.createServer(app);
  initMonitoringSocket(httpServer);
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '2mb' }));
  app.use(cookieParser());

  // Health & public config endpoints
  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      app_name: settings.appName,
      org_name: settings.orgName,
      report_address: settings.reportAddress,
      version: settings.appVersion,
      virustotal_configured: Boolean(settings.vtApiKey),
    });
  });

  app.get('/api/config', (_req, res) => {
    res.json({
      org_name: settings.orgName,
      report_address: settings.reportAddress,
      app_name: settings.appName,
      version: settings.appVersion,
      virustotal_configured: Boolean(settings.vtApiKey),
    });
  });

  app.get('/api/docs', (_req, res) => {
    res.json({
      title: `${settings.appName} API`,
      version: settings.appVersion,
      endpoints: [
        'GET /api/health',
        'GET /api/config',
        'POST /api/auth/login',
        'POST /api/auth/sso',
        'POST /api/auth/logout',
        'GET /api/me',
        'PATCH /api/me',
        'GET /api/submissions',
        'POST /api/submissions',
        'POST /api/submissions/upload',
        'GET /api/submissions/:id',
        'POST /api/submissions/:id/recheck',
        'POST /api/submissions/:id/comments',
        'GET /api/investigation',
        'PATCH /api/investigation/:id',
        'GET /api/dashboard',
        'GET /api/campaigns',
        'GET /api/iocs',
        'GET /api/iocs/stats',
        'POST /api/iocs',
        'POST /api/iocs/check',
        'POST /api/iocs/bulk',
        'POST /api/v1/ioc/check',
        'POST /api/v1/ioc/bulk-check',
        'GET /api/v1/ioc/search',
        'POST /api/v1/ioc/report',
        'POST /api/v1/ioc/block',
        'GET /api/v1/ioc/stats',
        'POST /api/detection/analyze',
        'GET /api/multimodal/providers',
        'POST /api/multimodal/analyze',
        'GET /api/v1/monitoring/events',
        'POST /api/v1/monitoring/probe',
      ],
    });
  });

  // Mount API routes
  app.use(authRouter);
  app.use(submissionsRouter);
  app.use(investigationRouter);
  app.use(dashboardRouter);
  app.use(campaignsRouter);
  app.use(iocsRouter);
  app.use(detectionRouter);
  app.use(multimodalRouter);
  app.use(monitoringRouter);

  app.use('/api', (_req, res) => {
    res.status(404).json({ detail: 'API route not found' });
  });

  const isProd = process.env.NODE_ENV === 'production';

  if (isProd) {
    const rootDist = path.resolve(__dirname, 'dist');
    const frontendDist = path.resolve(__dirname, 'frontend', 'dist');
    const distDir = fs.existsSync(path.join(rootDist, 'index.html')) ? rootDist : frontendDist;
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const vitePromise = import('vite').then(({ createServer: createViteServer }) =>
      createViteServer({
        configFile: path.resolve(__dirname, 'vite.config.ts'),
        server: { middlewareMode: true, hmr: false, ws: false },
        appType: 'custom',
      })
    );

    vitePromise.catch((err) => {
      console.error('Failed to initialize Vite:', err);
      process.exit(1);
    });

    app.use(async (req, res, next) => {
      try {
        const vite = await vitePromise;
        vite.middlewares(req, res, next);
      } catch (err) {
        next(err);
      }
    });

    app.get('*', async (req, res, next) => {
      try {
        const vite = await vitePromise;
        const indexPath = path.resolve(__dirname, 'frontend', 'index.html');
        let html = fs.readFileSync(indexPath, 'utf-8');
        html = await vite.transformIndexHtml(req.originalUrl, html);
        res.status(200).set({ 'Content-Type': 'text/html' }).end(html);
      } catch (err) {
        next(err);
      }
    });
  }

  httpServer.listen(PORT, HOST, () => {
    console.log(`Server running on http://${HOST}:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
