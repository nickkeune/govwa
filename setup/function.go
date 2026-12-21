package setup

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"fmt"
	"log"
	"os"

	"github.com/govwa/util/database"

	"golang.org/x/crypto/bcrypt"
)

const (
	DropUsersTable = `DROP TABLE IF EXISTS Users`

	CreateUsersTable = `CREATE TABLE Users (
		id int(10) NOT NULL AUTO_INCREMENT,
		uname varchar(100) NOT NULL,
		pass varchar(255) NOT NULL,
		PRIMARY KEY (id)
	  ) ENGINE=InnoDB AUTO_INCREMENT=3 DEFAULT CHARSET=latin1`

	InsertUser = `INSERT INTO Users (id, uname, pass) VALUES (?, ?, ?)`

	DropProfilesTable = `DROP TABLE IF EXISTS Profile`

	CreateProfilesTable = `CREATE TABLE Profile (
		profile_id int(10) NOT NULL AUTO_INCREMENT,
		user_id int(10) NOT NULL,
		full_name varchar(100) NOT NULL,
		city varchar(100) NOT NULL,
		phone_number varchar(15) NOT NULL,
		PRIMARY KEY (profile_id)
	  ) ENGINE=InnoDB AUTO_INCREMENT=3 DEFAULT CHARSET=latin1`

	InsertProfile = `INSERT INTO Profile VALUES (1,1,'Andro','Jakarta','08882112345'),(2,2,'Rocky','Bandung','08882112345')`
)

var DB *sql.DB
var err error

/*func init() {
	DB, err = database.Connect()
	if err != nil {
		log.Println(err.Error())
	}
}*/

func createUsersTable() error {

	DB, err = database.Connect()
	if err != nil {
		return err
	}

	users, err := hashSeedUsers()
	if err != nil {
		return err
	}

	_, err = DB.Exec(DropUsersTable)
	if err != nil {
		return err
	}
	_, err = DB.Exec(CreateUsersTable)
	if err != nil {
		return err
	}
	for _, u := range users {
		if _, err = DB.Exec(InsertUser, u.id, u.uname, u.hash); err != nil {
			return err
		}
	}
	for _, u := range users {
		if u.generatedPassword != "" {
			log.Printf("Generated password for GoVWA user %q: %s (set %s to choose your own)", u.uname, u.generatedPassword, u.passwordEnv)
		}
	}
	return nil
}

var seedUsers = []struct {
	id          int
	uname       string
	passwordEnv string
}{
	{1, "admin", "GOVWA_ADMIN_PASSWORD"},
	{2, "user1", "GOVWA_USER1_PASSWORD"},
}

type seedUser struct {
	id                int
	uname             string
	passwordEnv       string
	hash              string
	generatedPassword string
}

// hashSeedUsers bcrypt-hashes each seed user's password, taken from its
// passwordEnv or generated randomly, before any table is touched.
func hashSeedUsers() ([]seedUser, error) {
	users := make([]seedUser, 0, len(seedUsers))
	for _, s := range seedUsers {
		u := seedUser{id: s.id, uname: s.uname, passwordEnv: s.passwordEnv}
		password := os.Getenv(s.passwordEnv)
		if password == "" {
			generated, err := randomPassword()
			if err != nil {
				return nil, err
			}
			password = generated
			u.generatedPassword = generated
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
		if err != nil {
			return nil, fmt.Errorf("%s: %v", s.passwordEnv, err)
		}
		u.hash = string(hash)
		users = append(users, u)
	}
	return users, nil
}

func randomPassword() (string, error) {
	b := make([]byte, 18)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func createProfileTable() error {
	_, err = DB.Exec(DropProfilesTable)
	if err != nil {
		return err
	}
	_, err = DB.Exec(CreateProfilesTable)
	if err != nil {
		return err
	}
	_, err = DB.Exec(InsertProfile)
	if err != nil {
		return err
	}
	return nil
}
