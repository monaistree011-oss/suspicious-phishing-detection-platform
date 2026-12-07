import React, { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { Box, Tab, Tabs, Typography } from '@mui/material';
import StorageOutlinedIcon from '@mui/icons-material/StorageOutlined';
import { IOCStats } from '../components/ioc/IOCStats';
import { IOCChecker } from '../components/ioc/IOCChecker';
import { IOCBulkChecker } from '../components/ioc/IOCBulkChecker';
import { IOCSearch } from '../components/ioc/IOCSearch';
import { IOCReporter } from '../components/ioc/IOCReporter';
import type { IOCType } from '../api/ioc';
import { TOKENS } from '../theme';

type TabValue = 'check' | 'bulk' | 'search' | 'report';

const VALID_TYPES = new Set<IOCType>([
  'url',
  'domain',
  'ip',
  'hash_md5',
  'hash_sha1',
  'hash_sha256',
  'filename',
  'email',
]);

export const IOCManagementPage: React.FC = () => {
  const [searchParams] = useSearchParams();
  const [activeTab, setActiveTab] = useState<TabValue>('check');
  const [refreshKey, setRefreshKey] = useState(0);
  const [inspectedIOC, setInspectedIOC] = useState<{
    type: IOCType;
    value: string;
  } | null>(null);

  const rawTypeParam = searchParams.get('type') as IOCType | null;
  const rawType = rawTypeParam && VALID_TYPES.has(rawTypeParam) ? rawTypeParam : undefined;
  const rawValue = searchParams.get('value') || undefined;

  useEffect(() => {
    const tab = searchParams.get('tab');
    if (tab === 'check' || tab === 'bulk' || tab === 'search' || tab === 'report') {
      setActiveTab(tab);
    }
  }, [searchParams]);

  const handleDatabaseUpdated = () => setRefreshKey((k) => k + 1);

  const handleInspectIOC = (type: IOCType, value: string) => {
    setInspectedIOC({ type, value });
    setActiveTab('check');
  };

  return (
    <Box sx={{ display: 'grid', gap: 3 }}>
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
        <StorageOutlinedIcon sx={{ fontSize: 32, color: TOKENS.primary }} />
        <Box>
          <Typography variant="h4">IOC Management</Typography>
          <Typography variant="body2" sx={{ color: TOKENS.textMuted, mt: 0.25 }}>
            Check, search, and report Indicators of Compromise with live heuristics and VirusTotal enrichment
          </Typography>
        </Box>
      </Box>

      <IOCStats key={refreshKey} />

      <Box>
        <Tabs
          value={activeTab}
          onChange={(_e, val) => setActiveTab(val as TabValue)}
          variant="scrollable"
          scrollButtons="auto"
          sx={{ mb: 2.5 }}
        >
          <Tab value="check" label="Check" />
          <Tab value="bulk" label="Bulk Check" />
          <Tab value="search" label="Search" />
          <Tab value="report" label="Report" />
        </Tabs>

        {activeTab === 'check' && (
          <IOCChecker
            initialType={inspectedIOC?.type || rawType}
            initialValue={inspectedIOC?.value || rawValue}
            onDatabaseUpdated={handleDatabaseUpdated}
          />
        )}

        {activeTab === 'bulk' && <IOCBulkChecker />}

        {activeTab === 'search' && (
          <IOCSearch
            refreshKey={refreshKey}
            onInspectIOC={handleInspectIOC}
            onDatabaseUpdated={handleDatabaseUpdated}
          />
        )}

        {activeTab === 'report' && (
          <IOCReporter onDatabaseUpdated={handleDatabaseUpdated} />
        )}
      </Box>
    </Box>
  );
};
