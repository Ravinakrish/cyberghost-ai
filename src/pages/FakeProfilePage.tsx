import React, { useCallback, useEffect, useState } from 'react';
import { AlertCircle, Search, ShieldCheck, UserCheck, UserX } from 'lucide-react';
import { Card, CardHeader } from '../components/common/Card';
import { ProgressBar } from '../components/common/ProgressBar';
import { RiskBadge } from '../components/common/RiskBadge';
import { ScoreGauge } from '../components/common/ScoreGauge';
import { PROFILE_PAIRS } from '../data/profileData';
import { compareProfiles } from '../services/api';
import {
  ProfileComparisonResult,
  ProfileSimilarityPair,
  ProfileSnapshot,
} from '../types/threat';
import { formatNumber } from '../utils/formatters';

function nonNegativeInt(value: string): number {
  const num = Number(value);
  return Number.isFinite(num) && num >= 0 ? Math.floor(num) : 0;
}

export function FakeProfilePage() {
  const [selectedPairId, setSelectedPairId] = useState(PROFILE_PAIRS[0].id);
  const [official, setOfficial] = useState<ProfileSnapshot>(
    PROFILE_PAIRS[0].official
  );
  const [suspect, setSuspect] = useState<ProfileSnapshot>(PROFILE_PAIRS[0].suspect);
  const [includeAvatar, setIncludeAvatar] = useState<boolean>(false);
  const [avatarSimilarity, setAvatarSimilarity] = useState<number>(
    PROFILE_PAIRS[0].avatarSimilarity
  );
  const [comparison, setComparison] = useState<ProfileComparisonResult | null>(null);
  const [pairScores, setPairScores] = useState<Record<string, ProfileComparisonResult>>({});
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);

  const runComparison = useCallback(
    async (
      targetOfficial: ProfileSnapshot,
      targetSuspect: ProfileSnapshot,
      targetAvatar: number | null,
      pairId?: string
    ) => {
      setIsAnalyzing(true);
      setScanError(null);

      try {
        const result = await compareProfiles(
          targetOfficial,
          targetSuspect,
          targetAvatar
        );
        setComparison(result);
        if (pairId) {
          setPairScores((prev) => ({ ...prev, [pairId]: result }));
        }
      } catch (err) {
        setScanError(
          err instanceof Error
            ? err.message
            : 'Unable to compare profiles right now. Please check backend connection.'
        );
      } finally {
        setIsAnalyzing(false);
      }
    },
    []
  );

  // Run initial comparison on mount using the backend API (avatar excluded by default)
  useEffect(() => {
    void runComparison(
      PROFILE_PAIRS[0].official,
      PROFILE_PAIRS[0].suspect,
      null,
      PROFILE_PAIRS[0].id
    );
  }, [runComparison]);

  const loadPair = (pair: ProfileSimilarityPair) => {
    const nextOfficial = { ...pair.official };
    const nextSuspect = { ...pair.suspect };
    setSelectedPairId(pair.id);
    setOfficial(nextOfficial);
    setSuspect(nextSuspect);
    setAvatarSimilarity(pair.avatarSimilarity);
    void runComparison(
      nextOfficial,
      nextSuspect,
      includeAvatar ? pair.avatarSimilarity : null,
      pair.id
    );
  };

  const handleSubmit = (event: React.FormEvent) => {
    event.preventDefault();
    if (isAnalyzing) return;
    void runComparison(
      official,
      suspect,
      includeAvatar ? avatarSimilarity : null,
      selectedPairId
    );
  };

  return (
    <div className="page-stack">
      {/* Side-by-Side Comparison Inputs */}
      <form onSubmit={handleSubmit} className="page-stack">
        <div className="profile-compare-grid">
          <Card>
            <span className="profile-card-tag text-safe">
              <ShieldCheck size={14} /> Official Reference Profile
            </span>
            <div className="profile-form-grid">
              <div className="field">
                <label htmlFor="off-platform">Platform</label>
                <input
                  id="off-platform"
                  className="input"
                  value={official.platform}
                  onChange={(e) => setOfficial({ ...official, platform: e.target.value })}
                  disabled={isAnalyzing}
                />
              </div>
              <div className="field">
                <label htmlFor="off-handle">Handle</label>
                <input
                  id="off-handle"
                  className="input mono"
                  value={official.handle}
                  onChange={(e) => setOfficial({ ...official, handle: e.target.value })}
                  required
                  disabled={isAnalyzing}
                />
              </div>
              <div className="field span-2">
                <label htmlFor="off-name">Display Name</label>
                <input
                  id="off-name"
                  className="input"
                  value={official.displayName}
                  onChange={(e) =>
                    setOfficial({ ...official, displayName: e.target.value })
                  }
                  required
                  disabled={isAnalyzing}
                />
              </div>
              <div className="field span-2">
                <label htmlFor="off-bio">Bio</label>
                <textarea
                  id="off-bio"
                  className="textarea"
                  style={{ minHeight: 74 }}
                  value={official.bio}
                  onChange={(e) => setOfficial({ ...official, bio: e.target.value })}
                  disabled={isAnalyzing}
                />
              </div>
              <div className="field">
                <label htmlFor="off-followers">Followers</label>
                <input
                  id="off-followers"
                  type="number"
                  min={0}
                  className="input mono"
                  value={official.followers}
                  onChange={(e) =>
                    setOfficial({ ...official, followers: nonNegativeInt(e.target.value) })
                  }
                  disabled={isAnalyzing}
                />
              </div>
              <div className="field">
                <label htmlFor="off-following">Following</label>
                <input
                  id="off-following"
                  type="number"
                  min={0}
                  className="input mono"
                  value={official.following}
                  onChange={(e) =>
                    setOfficial({ ...official, following: nonNegativeInt(e.target.value) })
                  }
                  disabled={isAnalyzing}
                />
              </div>
              <div className="field span-2">
                <label htmlFor="off-age">Account Age (days)</label>
                <input
                  id="off-age"
                  type="number"
                  min={0}
                  className="input mono"
                  value={official.accountAgeDays}
                  onChange={(e) =>
                    setOfficial({
                      ...official,
                      accountAgeDays: nonNegativeInt(e.target.value),
                    })
                  }
                  disabled={isAnalyzing}
                />
              </div>
            </div>
          </Card>

          <Card>
            <span className="profile-card-tag text-danger">
              <UserX size={14} /> Suspect Profile
            </span>
            <div className="profile-form-grid">
              <div className="field">
                <label htmlFor="sus-platform">Platform</label>
                <input
                  id="sus-platform"
                  className="input"
                  value={suspect.platform}
                  onChange={(e) => setSuspect({ ...suspect, platform: e.target.value })}
                  disabled={isAnalyzing}
                />
              </div>
              <div className="field">
                <label htmlFor="sus-handle">Handle</label>
                <input
                  id="sus-handle"
                  className="input mono"
                  value={suspect.handle}
                  onChange={(e) => setSuspect({ ...suspect, handle: e.target.value })}
                  required
                  disabled={isAnalyzing}
                />
              </div>
              <div className="field span-2">
                <label htmlFor="sus-name">Display Name</label>
                <input
                  id="sus-name"
                  className="input"
                  value={suspect.displayName}
                  onChange={(e) =>
                    setSuspect({ ...suspect, displayName: e.target.value })
                  }
                  required
                  disabled={isAnalyzing}
                />
              </div>
              <div className="field span-2">
                <label htmlFor="sus-bio">Bio</label>
                <textarea
                  id="sus-bio"
                  className="textarea"
                  style={{ minHeight: 74 }}
                  value={suspect.bio}
                  onChange={(e) => setSuspect({ ...suspect, bio: e.target.value })}
                  disabled={isAnalyzing}
                />
              </div>
              <div className="field">
                <label htmlFor="sus-followers">Followers</label>
                <input
                  id="sus-followers"
                  type="number"
                  min={0}
                  className="input mono"
                  value={suspect.followers}
                  onChange={(e) =>
                    setSuspect({ ...suspect, followers: nonNegativeInt(e.target.value) })
                  }
                  disabled={isAnalyzing}
                />
              </div>
              <div className="field">
                <label htmlFor="sus-following">Following</label>
                <input
                  id="sus-following"
                  type="number"
                  min={0}
                  className="input mono"
                  value={suspect.following}
                  onChange={(e) =>
                    setSuspect({ ...suspect, following: nonNegativeInt(e.target.value) })
                  }
                  disabled={isAnalyzing}
                />
              </div>
              <div className="field span-2">
                <label htmlFor="sus-age">Account Age (days)</label>
                <input
                  id="sus-age"
                  type="number"
                  min={0}
                  className="input mono"
                  value={suspect.accountAgeDays}
                  onChange={(e) =>
                    setSuspect({
                      ...suspect,
                      accountAgeDays: nonNegativeInt(e.target.value),
                    })
                  }
                  disabled={isAnalyzing}
                />
              </div>
            </div>

            <div className="field" style={{ marginTop: 14 }}>
              <label
                htmlFor="include-avatar"
                style={{ display: 'flex', alignItems: 'center', gap: 8, cursor: 'pointer' }}
              >
                <input
                  id="include-avatar"
                  type="checkbox"
                  checked={includeAvatar}
                  onChange={(e) => setIncludeAvatar(e.target.checked)}
                  disabled={isAnalyzing}
                  style={{ accentColor: '#8b5cf6' }}
                />
                <span>
                  Include optional manual avatar estimate (not AI image recognition)
                </span>
              </label>
              {includeAvatar && (
                <>
                  <label htmlFor="avatar-sim" style={{ marginTop: 6 }}>
                    Manual Avatar Estimate:{' '}
                    <strong className="mono text-purple">{avatarSimilarity}%</strong>
                  </label>
                  <input
                    id="avatar-sim"
                    type="range"
                    min={0}
                    max={100}
                    value={avatarSimilarity}
                    onChange={(e) => setAvatarSimilarity(Number(e.target.value))}
                    disabled={isAnalyzing}
                    style={{ accentColor: '#8b5cf6' }}
                  />
                </>
              )}
            </div>
          </Card>
        </div>

        <div
          style={{
            display: 'flex',
            flexWrap: 'wrap',
            gap: 12,
            alignItems: 'center',
            justifyContent: 'space-between',
          }}
        >
          <span className="text-muted" style={{ fontSize: '0.84rem' }}>
            {includeAvatar
              ? `Manual avatar estimate (${avatarSimilarity}%) will be included in backend scoring.`
              : 'Avatar visual match is omitted (null) and excluded from the weighted backend score.'}
          </span>
          <button type="submit" className="btn btn-primary" disabled={isAnalyzing}>
            <Search size={16} />
            {isAnalyzing ? 'Comparing...' : 'Compare Profiles'}
          </button>
        </div>

        {scanError && (
          <div
            className="advice-callout"
            role="alert"
            style={{
              borderColor: 'rgba(239, 68, 68, 0.35)',
              background: 'rgba(239, 68, 68, 0.1)',
            }}
          >
            <AlertCircle size={18} style={{ color: '#ef4444', flexShrink: 0 }} />
            <div>
              <strong>Comparison Failed:</strong> {scanError}
            </div>
          </div>
        )}
      </form>

      {/* Similarity Score Breakdown */}
      <Card>
        <CardHeader
          title="Similarity Assessment Breakdown"
          subtitle="Backend handle (Levenshtein + leetspeak/homoglyph), bio overlap & behavioral scoring"
          action={
            comparison ? (
              <RiskBadge risk={comparison.risk} label={comparison.verdict} />
            ) : (
              <span className="badge badge-info">
                {isAnalyzing ? 'Analyzing...' : 'Awaiting Scan'}
              </span>
            )
          }
        />

        {comparison ? (
          <div className="breakdown-grid">
            <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: 14 }}>
              <ScoreGauge score={comparison.overallScore} label="Similarity" />
              <div className="text-muted" style={{ textAlign: 'center', fontSize: '0.84rem' }}>
                Comparing <strong className="mono">{official.handle}</strong> vs.{' '}
                <strong className="mono">{suspect.handle}</strong>
              </div>
            </div>

            <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
              <ProgressBar
                label="Handle Similarity (Normalized Levenshtein)"
                value={comparison.handleSimilarity}
                color="linear-gradient(90deg, #3b82f6, #8b5cf6)"
              />
              <ProgressBar
                label="Display Name Similarity"
                value={comparison.nameSimilarity}
                color="linear-gradient(90deg, #22d3ee, #3b82f6)"
              />
              <ProgressBar
                label="Bio Keyword Overlap"
                value={comparison.bioSimilarity}
                color="linear-gradient(90deg, #8b5cf6, #d946ef)"
              />
              {comparison.avatarSimilarity !== null ? (
                <ProgressBar
                  label="Avatar Estimate (Manual Input — Not AI)"
                  value={comparison.avatarSimilarity}
                  color="linear-gradient(90deg, #f59e0b, #ef4444)"
                />
              ) : (
                <div className="meta-tile">
                  <span>Avatar Visual Match</span>
                  <strong>Not provided (excluded from weighted score)</strong>
                </div>
              )}
              <ProgressBar
                label="Behavioral Anomaly Risk"
                value={comparison.behaviorRisk}
                color="linear-gradient(90deg, #ef4444, #f43f5e)"
              />

              <div className="signal-list" style={{ marginTop: 4 }}>
                {comparison.notes.map((note, idx) => (
                  <div className="signal-item" key={idx}>
                    <AlertCircle size={17} style={{ color: '#a78bfa', flexShrink: 0, marginTop: 2 }} />
                    <span style={{ color: '#e2e8f0' }}>{note}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        ) : (
          <div className="text-muted" style={{ padding: '20px 0', textAlign: 'center' }}>
            {isAnalyzing
              ? 'Running backend profile similarity analysis...'
              : 'Click "Compare Profiles" to run backend impersonation analysis.'}
          </div>
        )}
      </Card>

      {/* Flagged Lookalike Accounts Directory */}
      <Card>
        <CardHeader
          title="Sample Flagged Lookalike Accounts"
          subtitle="Click any row to load both profiles and run real backend comparison"
        />
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>
                <th>Platform</th>
                <th>Official Account</th>
                <th>Suspect Account</th>
                <th>Score</th>
                <th>Followers (Suspect)</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {PROFILE_PAIRS.map((pair) => {
                const res = pairScores[pair.id];
                const badgeRisk = res
                  ? res.risk
                  : pair.status === 'Confirmed Fake'
                    ? 'high'
                    : pair.status === 'Under Review'
                      ? 'medium'
                      : 'safe';
                return (
                  <tr
                    key={pair.id}
                    className={`row-clickable ${
                      selectedPairId === pair.id ? 'row-selected' : ''
                    }`}
                    onClick={() => {
                      if (!isAnalyzing) loadPair(pair);
                    }}
                  >
                    <td>
                      <UserCheck
                        size={14}
                        style={{ marginRight: 6, verticalAlign: 'middle', color: '#60a5fa' }}
                      />
                      {pair.official.platform}
                    </td>
                    <td className="mono">{pair.official.handle}</td>
                    <td className="mono">{pair.suspect.handle}</td>
                    <td className="mono">{res ? `${res.overallScore}/100` : '—'}</td>
                    <td className="text-muted">{formatNumber(pair.suspect.followers)}</td>
                    <td>
                      <RiskBadge risk={badgeRisk} label={pair.status} />
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
