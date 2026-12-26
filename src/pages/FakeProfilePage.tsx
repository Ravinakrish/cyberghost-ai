import { useMemo, useState } from 'react';
import { AlertCircle, ShieldCheck, UserCheck, UserX } from 'lucide-react';
import { Card, CardHeader } from '../components/common/Card';
import { ProgressBar } from '../components/common/ProgressBar';
import { RiskBadge } from '../components/common/RiskBadge';
import { ScoreGauge } from '../components/common/ScoreGauge';
import { PROFILE_PAIRS } from '../data/profileData';
import { ProfileSimilarityPair, ProfileSnapshot } from '../types/threat';
import { formatNumber } from '../utils/formatters';
import { compareProfilesMock } from '../utils/mockAnalyzers';

export function FakeProfilePage() {
  const [selectedPairId, setSelectedPairId] = useState(PROFILE_PAIRS[0].id);
  const [official, setOfficial] = useState<ProfileSnapshot>(
    PROFILE_PAIRS[0].official
  );
  const [suspect, setSuspect] = useState<ProfileSnapshot>(PROFILE_PAIRS[0].suspect);
  const [avatarSimilarity, setAvatarSimilarity] = useState<number>(
    PROFILE_PAIRS[0].avatarSimilarity
  );

  const loadPair = (pair: ProfileSimilarityPair) => {
    setSelectedPairId(pair.id);
    setOfficial({ ...pair.official });
    setSuspect({ ...pair.suspect });
    setAvatarSimilarity(pair.avatarSimilarity);
  };

  const comparison = useMemo(
    () => compareProfilesMock(official, suspect, avatarSimilarity),
    [official, suspect, avatarSimilarity]
  );

  return (
    <div className="page-stack">
      {/* Side-by-Side Comparison Inputs */}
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
              />
            </div>
            <div className="field">
              <label htmlFor="off-handle">Handle</label>
              <input
                id="off-handle"
                className="input mono"
                value={official.handle}
                onChange={(e) => setOfficial({ ...official, handle: e.target.value })}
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
              />
            </div>
            <div className="field">
              <label htmlFor="off-followers">Followers</label>
              <input
                id="off-followers"
                type="number"
                className="input mono"
                value={official.followers}
                onChange={(e) =>
                  setOfficial({ ...official, followers: Number(e.target.value) || 0 })
                }
              />
            </div>
            <div className="field">
              <label htmlFor="off-age">Account Age (days)</label>
              <input
                id="off-age"
                type="number"
                className="input mono"
                value={official.accountAgeDays}
                onChange={(e) =>
                  setOfficial({
                    ...official,
                    accountAgeDays: Number(e.target.value) || 0,
                  })
                }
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
              />
            </div>
            <div className="field">
              <label htmlFor="sus-handle">Handle</label>
              <input
                id="sus-handle"
                className="input mono"
                value={suspect.handle}
                onChange={(e) => setSuspect({ ...suspect, handle: e.target.value })}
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
              />
            </div>
            <div className="field">
              <label htmlFor="sus-followers">Followers</label>
              <input
                id="sus-followers"
                type="number"
                className="input mono"
                value={suspect.followers}
                onChange={(e) =>
                  setSuspect({ ...suspect, followers: Number(e.target.value) || 0 })
                }
              />
            </div>
            <div className="field">
              <label htmlFor="sus-age">Account Age (days)</label>
              <input
                id="sus-age"
                type="number"
                className="input mono"
                value={suspect.accountAgeDays}
                onChange={(e) =>
                  setSuspect({
                    ...suspect,
                    accountAgeDays: Number(e.target.value) || 0,
                  })
                }
              />
            </div>
          </div>

          <div className="field" style={{ marginTop: 14 }}>
            <label htmlFor="avatar-sim">
              Simulated Avatar Visual Match:{' '}
              <strong className="mono text-purple">{avatarSimilarity}%</strong>
            </label>
            <input
              id="avatar-sim"
              type="range"
              min={0}
              max={100}
              value={avatarSimilarity}
              onChange={(e) => setAvatarSimilarity(Number(e.target.value))}
              style={{ accentColor: '#8b5cf6' }}
            />
          </div>
        </Card>
      </div>

      {/* Similarity Score Breakdown */}
      <Card>
        <CardHeader
          title="Similarity Assessment Breakdown"
          subtitle="Live client-side handle (Levenshtein), bio overlap & behavioral scoring"
          action={<RiskBadge risk={comparison.risk} label={comparison.verdict} />}
        />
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
              label="Handle Similarity (Levenshtein)"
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
            <ProgressBar
              label="Avatar Visual Match (Simulated)"
              value={comparison.avatarSimilarity}
              color="linear-gradient(90deg, #f59e0b, #ef4444)"
            />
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
      </Card>

      {/* Flagged Lookalike Accounts Directory */}
      <Card>
        <CardHeader
          title="Sample Flagged Lookalike Accounts"
          subtitle="Click any row to load both profiles into the comparison workspace"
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
                const res = compareProfilesMock(
                  pair.official,
                  pair.suspect,
                  pair.avatarSimilarity
                );
                return (
                  <tr
                    key={pair.id}
                    className={`row-clickable ${
                      selectedPairId === pair.id ? 'row-selected' : ''
                    }`}
                    onClick={() => loadPair(pair)}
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
                    <td className="mono">{res.overallScore}/100</td>
                    <td className="text-muted">{formatNumber(pair.suspect.followers)}</td>
                    <td>
                      <RiskBadge risk={res.risk} label={pair.status} />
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
