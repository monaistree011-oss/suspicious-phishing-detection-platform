import React, { useState } from 'react';
import { Box, Button, Divider, FormControlLabel, Switch, Typography } from '@mui/material';
import DarkModeOutlinedIcon from '@mui/icons-material/DarkModeOutlined';
import LightModeOutlinedIcon from '@mui/icons-material/LightModeOutlined';
import { TOKENS } from '../theme';
import { useToast } from '../context/ToastContext';
import { useThemeMode } from '../App';

export const SettingsPage: React.FC = () => {
  const { showToast } = useToast();
  const { mode, toggle } = useThemeMode();
  const [emailAlerts, setEmailAlerts] = useState(true);
  const [verdictNotifications, setVerdictNotifications] = useState(true);
  const [defangByDefault, setDefangByDefault] = useState(true);
  const [compactTables, setCompactTables] = useState(false);

  return (
    <Box sx={{ maxWidth: 720 }}>
      <Typography variant="h4" sx={{ mb: 0.4 }}>
        Settings
      </Typography>
      <Typography sx={{ fontSize: '14px', color: TOKENS.textMuted, mb: 3 }}>
        Configure notification and workspace display preferences.
      </Typography>

      <Box
        className="glass-card"
        sx={{
          p: 3,
          display: 'flex',
          flexDirection: 'column',
          gap: 2,
        }}
      >
        <Typography sx={{ fontSize: '15.5px', fontWeight: 700 }}>Notifications</Typography>
        <FormControlLabel
          control={<Switch checked={emailAlerts} onChange={(e) => setEmailAlerts(e.target.checked)} />}
          label="Email me when a submission reaches a DONE verdict"
        />
        <FormControlLabel
          control={
            <Switch
              checked={verdictNotifications}
              onChange={(e) => setVerdictNotifications(e.target.checked)}
            />
          }
          label="Alert on DANGEROUS verdicts in workspace"
        />

        <Divider />

        <Typography sx={{ fontSize: '15.5px', fontWeight: 700 }}>Display</Typography>
        <FormControlLabel
          control={
            <Switch checked={defangByDefault} onChange={(e) => setDefangByDefault(e.target.checked)} />
          }
          label="Automatically refang hxxp:// and [.] indicators on paste"
        />
        <FormControlLabel
          control={
            <Switch checked={compactTables} onChange={(e) => setCompactTables(e.target.checked)} />
          }
          label="Use compact row spacing in submission tables"
        />

        {/* Theme toggle */}
        <Box sx={{
          display: 'flex', alignItems: 'center', justifyContent: 'space-between',
          p: 1.5, borderRadius: '10px',
          backgroundColor: TOKENS.cardSubtle,
          border: `1px solid ${TOKENS.cardBorder}`,
        }}>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
            {mode === 'dark'
              ? <DarkModeOutlinedIcon sx={{ fontSize: 20, color: TOKENS.primary }} />
              : <LightModeOutlinedIcon sx={{ fontSize: 20, color: TOKENS.verdict.SUSPICIOUS.color }} />
            }
            <Box>
              <Typography sx={{ fontSize: '14px', fontWeight: 600 }}>
                {mode === 'dark' ? 'Dark glass (default)' : 'Light glass'}
              </Typography>
              <Typography sx={{ fontSize: '12px', color: TOKENS.textMuted }}>
                Switch between dark and light glassmorphism variants
              </Typography>
            </Box>
          </Box>
          <Switch checked={mode === 'light'} onChange={toggle} />
        </Box>        <Box sx={{ display: 'flex', justifyContent: 'flex-end', pt: 1 }}>
          <Button variant="contained" onClick={() => showToast('Preferences saved')}>
            Save preferences
          </Button>
        </Box>
      </Box>
    </Box>
  );
};
