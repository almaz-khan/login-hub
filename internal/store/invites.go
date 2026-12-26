package store

// Registration links: the admin makes one, whoever opens it adds themselves to the hub, and it is
// spent. Single use, with an expiry, and only the token's hash is kept, as for passkey links. A link
// can carry groups, and the new person joins them.

import (
	"database/sql"
	"strings"
	"time"
)

// Invite: an unused, unexpired registration link
type Invite struct {
	ID      string   `json:"id"` // the token's hash: enough to delete the link, not to use it
	Groups  []string `json:"groups"`
	Created int64    `json:"created"`
	Expires int64    `json:"expires"`
}

// CreateInvite: a registration link's token; only its hash is stored
func (s *Store) CreateInvite(groups []string, actor string, ttl time.Duration) (string, error) {
	token, groups := random(), uniqueSorted(groups)
	err := s.tx(func(tx *sql.Tx) error {
		now := s.now()
		if _, err := tx.Exec(`DELETE FROM invites WHERE expires_at <= ?`, now.Unix()); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO invites (token_hash, created_at, expires_at) VALUES (?, ?, ?)`,
			TokenHash(token), now.Unix(), now.Add(ttl).Unix()); err != nil {
			return err
		}
		for _, g := range groups {
			if _, err := tx.Exec(`INSERT INTO invite_groups (invite, group_name) VALUES (?, ?)`, TokenHash(token), g); err != nil {
				return err
			}
		}
		return s.audit(tx, actor, "registration link", "groups: "+or(strings.Join(groups, ", "), "—"))
	})
	return token, dbRefusal(err)
}

// invites: the links still waiting to be used, for the admin UI
func (s *Store) invites() ([]Invite, error) {
	rows, err := s.db.Query(`SELECT i.token_hash, i.created_at, i.expires_at, coalesce(group_concat(g.group_name, ' '), '')
		FROM invites i LEFT JOIN invite_groups g ON g.invite = i.token_hash
		WHERE i.expires_at > ? GROUP BY i.token_hash ORDER BY i.created_at, i.token_hash`, s.now().Unix())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []Invite{}
	for rows.Next() {
		var i Invite
		var hash []byte
		var groups string
		if err := rows.Scan(&hash, &i.Created, &i.Expires, &groups); err != nil {
			return nil, err
		}
		i.ID, i.Groups = b64.EncodeToString(hash), uniqueSorted(strings.Fields(groups)) // group names have no spaces
		out = append(out, i)
	}
	return out, rows.Err()
}

func (s *Store) DeleteInvite(hash []byte, actor string) error {
	return s.tx(func(tx *sql.Tx) error {
		res, err := tx.Exec(`DELETE FROM invites WHERE token_hash = ?`, hash)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return refuse("This link was already used or deleted")
		}
		return s.audit(tx, actor, "registration link delete", "")
	})
}

// Invited: whether a registration link still works, and which login methods every app its groups
// open accepts (both, if they open none)
func (s *Store) Invited(token string) (ok, telegram, passkey bool, err error) {
	err = s.db.QueryRow(`SELECT
		EXISTS (SELECT 1 FROM invites WHERE token_hash = ?1 AND expires_at > ?2),
		coalesce(min(a.login_telegram), 1), coalesce(min(a.login_passkey), 1)
		FROM invite_groups g JOIN app_access x ON x.group_name = g.group_name JOIN apps a ON a.id = x.app
		WHERE g.invite = ?1`, TokenHash(token), s.now().Unix()).Scan(&ok, &telegram, &passkey)
	return ok, telegram, passkey, err
}

// NewPasskey: the passkey someone registers with, and the WebAuthn user handle it was made for
type NewPasskey struct {
	ID, Data, Handle []byte
	Label            string
}

// Register: the link (by its hash) spent and the new person in its groups, with their passkey if
// they made one, or nothing at all. ErrLinkUsed if the link no longer works. Returns the groups.
func (s *Store) Register(linkHash []byte, p Person, pk *NewPasskey) (groups []string, err error) {
	if !personKey.MatchString(p.Key) {
		return nil, refuse("Bad key")
	}
	if err := checkPerson(p.Name, p.TelegramID); err != nil {
		return nil, err
	}
	err = s.tx(func(tx *sql.Tx) error {
		now := s.now().Unix()
		var handle []byte
		if pk != nil {
			handle = pk.Handle
		}
		if _, err := tx.Exec(`INSERT INTO people (key, name, telegram_id, webauthn_handle, created_at) VALUES (?, ?, ?, ?, ?)`,
			p.Key, p.Name, nullable(p.TelegramID), handle, now); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO group_members (group_name, person) SELECT group_name, ? FROM invite_groups WHERE invite = ?`, p.Key, linkHash); err != nil {
			return err
		}
		// the groups are read, so the link can go; none to delete means it was used or has expired
		res, err := tx.Exec(`DELETE FROM invites WHERE token_hash = ? AND expires_at > ?`, linkHash, now)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return ErrLinkUsed
		}
		if pk != nil {
			if _, err := tx.Exec(`INSERT INTO passkeys (id, person, data, label, created_at) VALUES (?, ?, ?, ?, ?)`,
				pk.ID, p.Key, pk.Data, pk.Label, now); err != nil {
				return err
			}
		}
		var list string
		if err := tx.QueryRow(`SELECT coalesce(group_concat(group_name, ' '), '') FROM group_members WHERE person = ?`, p.Key).Scan(&list); err != nil {
			return err
		}
		groups = uniqueSorted(strings.Fields(list))
		return s.audit(tx, "registration", "person add", p.Key+": "+p.Name+"; groups: "+or(strings.Join(groups, ", "), "—"))
	})
	return groups, dbRefusal(err)
}
