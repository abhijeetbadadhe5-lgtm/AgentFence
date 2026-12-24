import React, { useState } from 'react';
import Sidebar from './components/Sidebar';
import LoginPage from './pages/LoginPage';
import OverviewPage from './pages/OverviewPage';
import AuditEventsPage from './pages/AuditEventsPage';
import DelegationExplorerPage from './pages/DelegationExplorerPage';
import PolicyManagementPage from './pages/PolicyManagementPage';
import RegistryPage from './pages/RegistryPage';
import AttackLabPage from './pages/AttackLabPage';
import TenantManagementPage from './pages/TenantManagementPage';
import ApprovalsPage from './pages/ApprovalsPage';
import { api, hasSession } from './services/api';

export type TabType = 'overview' | 'audit' | 'delegation' | 'approvals' | 'policy' | 'registry' | 'attack-lab' | 'tenants';

export default function App() {
  const [activeTab, setActiveTab] = useState<TabType>('overview');
  const [signedIn, setSignedIn] = useState<boolean>(hasSession());

  if (!signedIn) {
    return <LoginPage onSignedIn={() => setSignedIn(true)} />;
  }

  return (
    <div className="app-container">
      <Sidebar activeTab={activeTab} onSelectTab={setActiveTab} />
      <main className="main-content">
        <header className="top-bar">
          <div className="page-title">
            <span style={{ color: 'var(--accent-cyan)' }}>AgentFence</span> — AI Agent Security Gateway
          </div>
          <div className="top-bar-right">
            <span className="badge badge-info">MCP 2024-11-05</span>
            <span className="badge badge-allow">Hash-Chained Audit</span>
            <a href="/docs" target="_blank" rel="noreferrer" className="btn btn-secondary" style={{ textDecoration: 'none' }}>
              API Docs
            </a>
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => {
                api.signOut();
                setSignedIn(false);
              }}
            >
              Sign out
            </button>
          </div>
        </header>

        <div className="content-body">
          {activeTab === 'overview' && <OverviewPage onNavigate={setActiveTab} />}
          {activeTab === 'audit' && <AuditEventsPage />}
          {activeTab === 'delegation' && <DelegationExplorerPage />}
          {activeTab === 'approvals' && <ApprovalsPage />}
          {activeTab === 'policy' && <PolicyManagementPage />}
          {activeTab === 'registry' && <RegistryPage />}
          {activeTab === 'attack-lab' && <AttackLabPage />}
          {activeTab === 'tenants' && <TenantManagementPage />}
        </div>
      </main>
    </div>
  );
}
