package setup

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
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

	_, err = DB.Exec(DropUsersTable)
	if err != nil {
		return err
	}
	_, err = DB.Exec(CreateUsersTable)
	if err != nil {
		return err
	}
	for _, u := range seedUsers {
		if err = insertSeedUser(u.id, u.uname, u.passwordEnv); err != nil {
			return err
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

// insertSeedUser stores a bcrypt hash of the password taken from passwordEnv,
// or of a random password that is printed once to the server log.
func insertSeedUser(id int, uname, passwordEnv string) error {
	password := os.Getenv(passwordEnv)
	generated := password == ""
	if generated {
		password, err = randomPassword()
		if err != nil {
			return err
		}
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return err
	}

	if _, err = DB.Exec(InsertUser, id, uname, string(hash)); err != nil {
		return err
	}

	if generated {
		log.Printf("Generated password for GoVWA user %q: %s (set %s to choose your own)", uname, password, passwordEnv)
	}
	return nil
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
