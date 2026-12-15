require('dotenv').config();
const express = require('express');
const app = express();
const mysql = require('mysql2');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const { rateLimit } = require('express-rate-limit');
const tokenSecret = process.env.JWT_SECRET || process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');


const connection = mysql.createConnection({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
  port: process.env.DB_PORT
});

connection.connect((err) => {
  if (err) {
    console.error('Erreur de connexion à la base de données :', err);
    return;
  }
  console.log('Connecté à la base de données MySQL.');
});

app.use(express.static('public'));
app.use('/leaflet', express.static('leaflet'));
app.use(express.json());


// Limite par adresse IP : 20 connexions échouées par 15 minutes.
const limiteConnexionIp = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20,
  skipSuccessfulRequests: true,
  standardHeaders: true,
  legacyHeaders: false,
  message: { message: 'Trop de tentatives. Réessayez dans 15 minutes.' }
});

// Verrouillage temporaire par login : 5 échecs par 15 minutes, quelle que soit l'adresse IP.
// Le login est normalisé car MySQL peut considérer "admin", "ADMIN" et "àdmin " comme identiques.
const verrouillageLogin = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
  skipSuccessfulRequests: true,
  standardHeaders: true,
  legacyHeaders: false,
  keyGenerator: (req) => req.body.login.normalize('NFKD').replace(/\p{M}/gu, '').trim().toLowerCase(),
  message: { message: 'Trop de tentatives. Réessayez dans 15 minutes.' }
});

// Limite par adresse IP : 10 demandes d'inscription par heure.
const limiteInscription = rateLimit({
  windowMs: 60 * 60 * 1000,
  limit: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { message: 'Trop de demandes d\'inscription. Réessayez plus tard.' }
});

// Hash factice : la connexion prend le même temps que le login existe ou non.
const hashFactice = bcrypt.hashSync(crypto.randomBytes(16).toString('hex'), 10);

// Empreinte du mot de passe actuel : elle change avec lui, ce qui invalide les anciens tokens.
function versionToken(hashedPassword) {
  return crypto.createHmac('sha256', tokenSecret).update(hashedPassword).digest('hex');
}

function creerToken(user, hashedPassword) {
  return jwt.sign({ Id: user.Id, login: user.login, version: versionToken(hashedPassword) }, tokenSecret, { expiresIn: '1h' });
}

// Vérifie la signature du token, puis que le compte existe encore avec le même mot de passe.
function requireToken(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ message: 'Connexion requise.' });

  jwt.verify(token, tokenSecret, (err, payload) => {
    if (err) return res.status(401).json({ message: 'Token invalide.' });

    connection.query('SELECT Id, login, password FROM user WHERE Id = ?', [payload.Id], (err, results) => {
      if (err) {
        console.error('Erreur lors de la vérification du token :', err);
        return res.status(500).json({ message: 'Erreur serveur' });
      }
      if (results.length === 0 || payload.version !== versionToken(results[0].password)) {
        return res.status(401).json({ message: 'Token invalide.' });
      }
      req.user = { Id: results[0].Id, login: results[0].login };
      next();
    });
  });
}

function requireAdmin(req, res, next) {
  requireToken(req, res, () => {
    if (req.user.login !== 'admin') {
      return res.status(403).json({ message: 'Accès réservé à l\'administrateur.' });
    }
    next();
  });
}



// Inscription avec mot de passe haché et ne pas pouvoir créer 2 user avec le même login et 8 caractères minimum pour le mot de passe
// Le même message est renvoyé pour toute inscription refusée, sans préciser que le login existe.
const inscriptionRefusee = { message: 'Inscription impossible avec ces informations.' };

app.post('/register', limiteInscription, async (req, res) => {
  const { inputValue, password } = req.body || {};

  if (typeof inputValue !== 'string' || typeof password !== 'string' || !inputValue || !password) {
    return res.status(400).json({ message: 'Login et mot de passe requis.' });
  }

  if (password.length < 8) {
    return res.status(400).json({ message: 'Le mot de passe doit contenir au moins 8 caractères.' });
  }

  let hashedPassword;
  try {
    // Haché avant la vérification du login pour que le temps de réponse ne révèle rien.
    hashedPassword = await bcrypt.hash(password, 10);
  } catch (err) {
    return res.status(500).json({ message: 'Erreur lors du hachage du mot de passe' });
  }

  connection.query('SELECT Id FROM user WHERE login = ?', [inputValue], (err, results) => {
    if (err) {
      console.error('Erreur lors de la vérification du login :', err);
      return res.status(500).json({ message: 'Erreur serveur' });
    }
    if (results.length > 0) {
      return res.status(400).json(inscriptionRefusee);
    }

    connection.query(
      'INSERT INTO user (login, password) VALUES (?, ?)',
      [inputValue, hashedPassword],
      (err, results) => {
        // Deux inscriptions simultanées : la contrainte UNIQUE (migration.sql) bloque la seconde.
        if (err && err.code === 'ER_DUP_ENTRY') {
          return res.status(400).json(inscriptionRefusee);
        }
        if (err) {
          console.error('Erreur lors de l\'insertion dans la base de données :', err);
          return res.status(500).json({ message: 'Erreur serveur' });
        }
        res.json({ message: 'Inscription réussie !', userId: results.insertId });
      }
    );
  });
});

  //route se connecter 
  function verifierChampsConnexion(req, res, next) {
    const { login, password } = req.body || {};
    if (typeof login !== 'string' || typeof password !== 'string') {
      return res.status(400).json({ message: 'Login et mot de passe requis.' });
    }
    next();
  }

  app.post('/connexion', limiteConnexionIp, verifierChampsConnexion, verrouillageLogin, (req, res) => {
    const { login, password } = req.body;
    connection.query('SELECT * FROM user WHERE login = ?', [login], async (err, results) => {
      if (err) {
        console.error('Erreur lors de la vérification des identifiants :', err);
        res.status(500).json({ message: 'Erreur serveur' });
        return;
      }

      try {
        const hash = results.length > 0 ? results[0].password : hashFactice;
        const passwordIsValid = await bcrypt.compare(password, hash);
        if (results.length === 0 || !passwordIsValid) {
          res.status(401).json({ message: 'Identifiants invalides' });
          return;
        }

        const user = { Id: results[0].Id, login: results[0].login };
        const token = creerToken(user, results[0].password);
        res.json({ message: 'Connexion réussie !', user, token });
      } catch (compareErr) {
        console.error('Erreur lors de la vérification du mot de passe :', compareErr);
        res.status(500).json({ message: 'Erreur serveur' });
      }
    });
  });

  app.get('/session', requireToken, (req, res) => {
    res.json({ user: req.user });
  });

  //route qui permet au user de supprimer son compte 
  app.post('/supprimerCompte', requireToken, (req, res) => {
    const user = req.user;
    if (user.login === 'admin') {
      res.status(403).json({ message: 'Suppression non autorisée.' });
      return;
    }

    connection.query(
      'DELETE FROM user WHERE Id = ? AND login <> ?',
      [user.Id, 'admin'],
      (err, results) => {
        if (err) {
          console.error('Erreur lors de la suppression dans la base de données :', err);
          res.status(500).json({ message: 'Erreur serveur' });
          return;
        }
        if (results.affectedRows === 0) {
          res.status(404).json({ message: 'Compte introuvable ou suppression non autorisée.' });
          return;
        }
        res.json({ message: 'Suppression réussie !' });
      }
    );
  });


  //route qui permet de récupérer tout les utilisateurs sauf l'admin
  app.get('/afficherUsers', requireAdmin, (req, res) => {
    connection.query('SELECT Id, login FROM user WHERE login != ?', ['admin'], (err, results) => {
      if (err) {
        console.error('Erreur lors de la récupération des utilisateurs :', err);
        res.status(500).json({ message: 'Erreur serveur' });
        return;
      }
      res.json({ message: 'Liste des utilisateurs récupérée avec succès !', user: results });
    });
  });

  // Supprime l'utilisateur demandé, après vérification de l'admin.
  app.post('/supprimerUser', requireAdmin, (req, res) => {
    connection.query(
      'DELETE FROM user WHERE Id = ? AND login <> ?',
      [req.body.id, 'admin'],
      (err, results) => {
        if (err) {
          console.error('Erreur lors de la suppression dans la base de données :', err);
          res.status(500).json({ message: 'Erreur serveur' });
          return;
        }
        if (results.affectedRows === 0) {
          res.status(404).json({ message: 'Utilisateur introuvable ou suppression non autorisée.' });
          return;
        }
        res.json({ message: 'Suppression réussie !' });
      }
    );
  });

  //route qui permet de changer le mot de passe d'un utilisateur et on ne peux pas changer pour remettre le même mot de passe que l'ancien et faire en sorte d'avoir 8 caractères minimum pour le mot de passe
  app.post('/changerMotDePasse', requireToken, (req, res) => {
    const user = req.user;
    const { newPassword } = req.body || {};

    if (typeof newPassword !== 'string' || newPassword.length < 8) {
      return res.status(400).json({ message: 'Le mot de passe doit contenir au moins 8 caractères.' });
    }

    connection.query('SELECT password FROM user WHERE Id = ?', [user.Id], async (err, results) => {
      if (err) {
        console.error('Erreur lors de la récupération du mot de passe :', err);
        return res.status(500).json({ message: 'Erreur serveur' });
      }
      if (results.length === 0) {
        return res.status(404).json({ message: 'Utilisateur introuvable.' });
      }

      try {
        // Vérifier si le nouveau mot de passe est le même que l'ancien
        if (await bcrypt.compare(newPassword, results[0].password)) {
          return res.status(400).json({ message: 'Le nouveau mot de passe ne peut pas être le même que l\'ancien.' });
        }

        const hashedPassword = await bcrypt.hash(newPassword, 10);
        connection.query(
          'UPDATE user SET password = ? WHERE Id = ?',
          [hashedPassword, user.Id],
          (err, results) => {
            if (err) {
              console.error('Erreur lors de la mise à jour du mot de passe :', err);
              return res.status(500).json({ message: 'Erreur serveur' });
            }
            if (results.affectedRows === 0) {
              return res.status(404).json({ message: 'Utilisateur introuvable.' });
            }
            // Les anciens tokens ne sont plus valides : on en donne un nouveau à cette session.
            res.json({ message: 'Mot de passe changé avec succès !', token: creerToken(user, hashedPassword) });
          }
        );
      } catch (err) {
        console.error('Erreur lors du hachage du mot de passe :', err);
        res.status(500).json({ message: 'Erreur serveur' });
      }
    });
  });

  // Les positions GPS sont réservées aux utilisateurs connectés.
  app.get('/getGPSposition', requireToken, (req, res) => {
    connection.query('SELECT lat, lng FROM gps', (err, results) => {
      if (err) {
        console.error('Erreur lors de la récupération des positions GPS :', err);
        res.status(500).json({ message: 'Erreur serveur' });
        return;
      }
      res.json(results);
      console.log('Positions GPS récupérées avec succès !');
    });
  });

  const PORT = process.env.PORT || 5000;
  app.listen(PORT, () => {
    console.log('Server running on port ' + PORT);
  });