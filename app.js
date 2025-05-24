require('dotenv').config();
const express = require('express');
const https = require('https');
const http = require('http');
const fs = require('fs');
const path = require('path');
const mariadb = require('mariadb');
const axios = require('axios');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const cors = require('cors');

const app = express();
app.use(express.json());

app.use(cors({
  origin: '*', // Ajusta según tu frontend
  credentials: true
}));

// Configuración de la base de datos MariaDB
const pool = mariadb.createPool({
  host: process.env.DB_HOST,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
  port: process.env.DB_PORT || 3306,
  connectionLimit: 10,
  bigIntAsNumber: true
});

// Middleware para autenticación JWT
const authenticateJWT = (req, res, next) => {
  const authHeader = req.headers.authorization;
  if (!authHeader) return res.sendStatus(401);

  const token = authHeader.split(' ')[1];
  jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
    if (err) return res.sendStatus(403);
    req.user = user;
    next();
  });
};

// Clase para manejo de token UCI (según tu código original)
class UCITokenManager {
  constructor() {
    this.token = null;
  }

  async getToken() {
    if (this.token && Date.now() < this.token.expires_at) {
      return this.token.access_token;
    }

    const params = new URLSearchParams();
    params.append('grant_type', 'client_credentials');
    params.append('client_id', process.env.AZURE_CLIENT_ID);
    params.append('client_secret', process.env.AZURE_CLIENT_SECRET);
    params.append('scope', process.env.AZURE_SCOPE);

    try {
      const response = await axios.post(process.env.AZURE_TOKEN_URL, params, {
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
      });

      this.token = {
        ...response.data,
        expires_at: Date.now() + (response.data.expires_in * 1000) - 60000 
      };
      return this.token.access_token;
    } catch (error) {
      console.error('Error obteniendo token UCI:', error);
      throw error;
    }
  }
}

const uciTokenManager = new UCITokenManager();

// --- Aquí van tus rutas y lógica API ---
// Por ejemplo, ruta de login:
app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Missing Data' });

  let conn;
  try {
    conn = await pool.getConnection();
    const rows = await conn.query('SELECT * FROM users WHERE username = ?', [username]);
    if (rows.length === 0) return res.status(401).json({ error: 'Invalid Credentials' });

    const user = rows[0];
    const valid = await bcrypt.compare(password, user.userpassword);
    if (!valid) return res.status(401).json({ error: 'Invalid Credentials' });

    const token = jwt.sign({
      iduser: user.iduser,
      username: user.username,
      country: user.country_code,
      is_admin: user.is_admin,
      is_fdn: user.is_fdn
    }, process.env.JWT_SECRET, { expiresIn: '1h' });
    res.json({ token });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Error DB connection' });
  } finally {
    if (conn) conn.release();
  }
});

app.get('/api/corredores', authenticateJWT, async (req, res) => {
  let conn;
  try {
    conn = await pool.getConnection();
    const rows = await conn.query('SELECT * FROM corredores');
    res.json(rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Error getting riders' });
  } finally {
    if (conn) conn.release();
  }
});

app.get('/api/pais/:id', authenticateJWT, async (req, res) => {
  let conn;
  try {
    conn = await pool.getConnection();
    const elID = req.params.id;
    const rows = await conn.query(
      'SELECT * FROM countries c WHERE countrycode = ?', 
      [elID]
    );
    res.json(rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Error getting country' });
  } finally {
    if (conn) conn.release();
  }
}); 

app.get('/api/waitlist/:pais', authenticateJWT, async (req, res) => {
  let conn;
  try {
    conn = await pool.getConnection();
    const Pais = req.params.pais;
    const rows = await conn.query(`
      select r.idregistration, r.idrider, registrationstatus , firstname , lastnmae , uciid , transponder, classname , c.idclass, gender 
      FROM  registration r 
      join riders r2 on r2.idrider  = r.idrider
      join classes c on r2.idclass = c.idclass
      join countries c2 on c2.idcountry = r2.idcountry
      where c2.countrycode = ?
      and upper(registrationstatus) = 'SUCCESS'
      and r.waitlist = 'Y'`,
      [Pais]
    );
    res.json(rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Error getting waitlist' });
  } finally {
    if (conn) conn.release();
  }
});

app.get('/api/waitlistcatpais/:codigopais', authenticateJWT, async (req, res) => {
  try {
    const conn = await pool.getConnection();
    const codigopais = req.params.codigopais.toUpperCase();
    const rows = await conn.query(`
    select c.idclass, c.classname, c.maxriders , c.maxriderperhostcountry, c.maxriderspercountry, CAST(COUNT(r2.idregistration) AS CHAR) AS qty
    from registration r2
    join riders r on r.idrider = r2.idrider
    join countries c2 on c2.idcountry = r.idcountry
    join classes c on r.idclass = c.idclass
    where c2.countrycode = 'CHI'
    and r2.waitlist = 'Y'
    and upper(registrationstatus) = 'SUCCESS'
    group by c.idclass, c.classname, c.maxriders , c.maxriderperhostcountry, c.maxriderspercountry
    `, [codigopais]);  // Convertir a mayúsculas
    conn.release();
    res.json(rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Error al obtener pilotos' });
  }
});

app.get('/api/contarcorredorescatpais/:codigopais', authenticateJWT, async (req, res) => {
  try {
    const conn = await pool.getConnection();
    const codigopais = req.params.codigopais.toUpperCase();
   console.log(codigopais);
    const rows = await conn.query(`
    select c.idclass, c.classname, c.maxriders , c.maxriderperhostcountry, c.maxriderspercountry, CAST(COUNT(r2.idregistration) AS CHAR) AS qty
    from registration r2
    join riders r on r.idrider = r2.idrider
    join countries c2 on c2.idcountry = r.idcountry
    join classes c on r.idclass = c.idclass
    where c2.countrycode = 'CHI'
    and r2.waitlist = 'N'
    and upper(registrationstatus) = 'SUCCESS'
    group by c.idclass, c.classname, c.maxriders , c.maxriderperhostcountry, c.maxriderspercountry
    `, [codigopais]);  // Convertir a mayúsculas
    conn.release();
    res.json(rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Error al obtener pilotos' });
  }
  });

  app.get('/api/maximus/:codigopais/:classname', authenticateJWT, async (req, res) => {
    try {
      const conn = await pool.getConnection();
      const codigopais = req.params.codigopais.toUpperCase();
      const classname = req.params.classname.toUpperCase();
      
      console.log("select c.classname, c.maxriders, c.maxriderspercountry,  ( select count(*) from classes c join riders r on r.idclass = c.idclass join registration r2 on r2.idrider = r.idrider join countries c2 on c2.idcountry = r.idcountry where c2.countrycode = '"+codigopais+"' and c.idclass = "+classname+" ) totalporpais,  ( select count(*) from classes c join riders r on r.idclass = c.idclass join registration r2 on r2.idrider = r.idrider join countries c2 on c2.idcountry = r.idcountry and c.idclass = "+classname+" ) totalglobal FROM  classes c  WHERE  c.idclass = "+classname);
      const rows = await conn.query("select c.classname, c.maxriders, c.maxriderspercountry,  ( select count(*) from classes c join riders r on r.idclass = c.idclass join registration r2 on r2.idrider = r.idrider join countries c2 on c2.idcountry = r.idcountry where c2.countrycode = '"+codigopais+"' and c.idclass = "+classname+" ) totalporpais,  ( select count(*) from classes c join riders r on r.idclass = c.idclass join registration r2 on r2.idrider = r.idrider join countries c2 on c2.idcountry = r.idcountry and c.idclass = "+classname+" ) totalglobal FROM  classes c  WHERE  c.idclass = "+classname);  // Convertir a mayúsculas
      conn.release();
      res.json(rows);
    } catch (err) {
      console.error(err);
      res.status(500).json({ error: 'Error al obtener pilotos' });
    }
  });

  app.get('/api/registeredpercountry/:codigopais', authenticateJWT, async (req, res) => {
    try {
      const conn = await pool.getConnection();
      const codigopais = req.params.codigopais.toUpperCase();
      const rows = await conn.query(`
      select r.idregistration, r.idrider, registrationstatus , firstname , lastnmae , uciid , transponder, classname , c.idclass, gender 
      FROM  registration r 
      join riders r2 on r2.idrider  = r.idrider
      join classes c on r2.idclass = c.idclass
      join countries c2 on c2.idcountry = r2.idcountry
      where c2.countrycode = ?
      and upper(registrationstatus) = 'SUCCESS'
      and r.waitlist = 'N'`,
      [codigopais]);  // Convertir a mayúsculas
      conn.release();
      res.json(rows);
    } catch (err) {
      console.error(err);
      res.status(500).json({ error: 'Error al obtener pilotos' });
    }
    });


app.get('/api/getaclass/:gender/:age', authenticateJWT, async (req, res) => {
  let conn;
  try {
    conn = await pool.getConnection();
    const gender = req.params.gender;
    const age = req.params.age;
    const rows = await conn.query('select * from classes c where age = ? and gender = ?',[gender, age]);
    res.json(rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Error getting a class' });
  } finally {
    if (conn) conn.release();
  }
});

app.get('/api/paises', async (req, res) => {
  let conn;
  try {
    conn = await pool.getConnection();
    const gender = req.params.gender;
    const age = req.params.age;
    const rows = await conn.query('SELECT idcountry, countrycode, countryname, continentcode FROM ptwc.countries');
    res.json(rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Error getting a country' });
  } finally {
    if (conn) conn.release();
  }
});
   
app.get('/api/usuarios', authenticateJWT, async (req, res) => {
  let conn;
  try {
    conn = await pool.getConnection();
    const gender = req.params.gender;
    const age = req.params.age;
    const rows = await conn.query('select u.iduser, u.username, u.userpassword, u.is_admin, u.is_fdn, u.country_code from users u ');
    res.json(rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Error getting users' });
  } finally {
    if (conn) conn.release();
  }
});

app.get('/api/categorias', authenticateJWT, async (req, res) => {
  let conn;
  try {
    conn = await pool.getConnection();
    const rows = await conn.query('SELECT idclass, classname, maxriders, maxriderspercountry, maxriderperhostcountry FROM ptwc_registration.classes');
    res.json(rows);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Error getting riders' });
  } finally {
    if (conn) conn.release();
  }
});

app.get('/api/uci/riders', authenticateJWT, async (req, res) => {
  try {
    const token = await uciTokenManager.getToken();
    const { lastname, firstname, uciid } = req.query;

    const isValidParam = (value) => value !== undefined && value !== null && value !== '0' && value !== 0 && value !== '';

    const params = {};
    if (isValidParam(lastname)) params['filter.lastname'] = lastname;
    if (isValidParam(firstname)) params['filter.firstname'] = firstname;
    if (isValidParam(uciid)) params.uciid = uciid;

    const response = await axios.get('https://api.uci.ch/v1/ucibws/contacts/riders', {
      params,
      headers: { Authorization: `Bearer ${token}` }
    });

    res.json(response.data);
  } catch (error) {
    console.error(error.response?.data || error.message);
    res.status(500).json({ error: 'Riders connection failed' });
  }
});

app.get('/api/uci/countries', authenticateJWT, async (req, res) => {
  try {
    const token = await uciTokenManager.getToken();

    const response = await axios.get('https://api.uci.ch/v1/ucibws/global/countries', {
      headers: { Authorization: `Bearer ${token}` }
    });

    res.json(response.data);
  } catch (error) {
    console.error(error.response?.data || error.message);
    res.status(500).json({ error: 'Countries endpoint fail' });
  }
});

app.get('/api/uci/competitions', authenticateJWT, async (req, res) => {
    try {
      const token = await uciTokenManager.getToken();
      const { year, country, discipline } = req.query;
  
      const params = {};
      if (year && year !== '0' && year !== 0) params.year = year;
      if (country && country !== '0' && country !== 0) params.country = country;
      if (discipline && discipline !== '0' && discipline !== 0) params.discipline = discipline;
  
      const response = await axios.get('https://api.uci.ch/v1/ucibws/competitions', {
        params,
        headers: { Authorization: `Bearer ${token}` }
      });
  
      res.json(response.data);
    } catch (error) {
      console.error(error.response?.data || error.message);
      res.status(500).json({ error: 'Fail competitions connect' });
    }
  });

app.get('/api/uci/competitions/:id', authenticateJWT, async (req, res) => {
  try {
    const token = await uciTokenManager.getToken();
    const { id } = req.params;

    const response = await axios.get(`https://api.uci.ch/v1/ucibws/competitions/${id}`, {
      headers: { Authorization: `Bearer ${token}` }
    });

    res.json(response.data);
  } catch (error) {
    console.error(error.response?.data || error.message);
    res.status(500).json({ error: 'Competitions UCI fail' });
  }
});

app.post('/api/createcheckout', authenticateJWT, async (req, res) => {
  try {
    const { amount, currency } = req.body;

    // Validar amount y currency o usar valores por defecto del .env
    const paymentAmount = amount || process.env.EVENT_PRICE || 30;
    const paymentCurrency = (currency || process.env.EVENT_CURRENCY || 'EUR').toUpperCase();

    // Construir el payload para SumUp
    const data = {
      checkout_reference: `ptwc_${Date.now()}`, // referencia única
      amount: paymentAmount.toString(),
      currency: paymentCurrency,
      merchant_code: process.env.SUMUP_MERCHANT_CODE || 'MDDVEZ6X', // tu merchant_code
      description: "Payment for PTWC 2025 Event",
      return_url: process.env.FRONTEND_URL || 'http://localhost:4200',
      redirect_url: process.env.FRONTEND_URL || 'http://localhost:4200',
      purpose: "CHECKOUT"
    };

    const config = {
      method: 'post',
      url: 'https://api.sumup.com/v0.1/checkouts',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${process.env.SUMUP_API_KEY || 'sup_sk_YLRnGkHPui7aNxGqUowXdoNQLv5WVsPAx'}`
      },
      data: data
    };

    const response = await axios(config);

    res.json({
      checkoutId: response.data.id,
      amount: response.data.amount,
      currency: response.data.currency,
      description: response.data.description
    });

  } catch (error) {
    res.status(500).json({ error: 'Error creando checkout de pago' });
  }
});

app.post('/api/savepayment', async (req, res) => {
  const { status, amount, description, checkoutid, merchantcode, waitlist } = req.body;
  let conn;
  try {
    conn = await pool.getConnection();
    await conn.query("INSERT INTO payment (status, amount, description, checkoutid, merchantcode, waitlist) VALUES('"+status+"', '"+amount+"', '"+description+"', '"+checkoutid+"', '"+merchantcode+"', '"+waitlist+"')");
    res.status(201).json({ message: 'Payment Created' });
  } catch (err) {
    if (err.code === 'ER_DUP_ENTRY') return res.status(400).json({ error: 'Payment Exists' });
    console.error(err);
    res.status(500).json({ error: 'Error connecting DB' });
  } finally {
    if (conn) conn.release();
  }
});

app.post('/api/newuser', async (req, res) => {
  const { username, userpassword, is_admin, is_fdn, country_code } = req.body;
  const adminValue = is_admin ? 1 : 0;
  const fdnValue = is_fdn ? 1 : 0;
  let conn;
  try {
    conn = await pool.getConnection();
    await conn.query("INSERT INTO users (username, userpassword, is_admin, is_fdn, country_code) VALUES('"+username+"', '"+userpassword+"', '"+adminValue+"', '"+fdnValue+"', '"+country_code+"')");    
    res.status(201).json({ message: 'User Created' });
  } catch (err) {
    if (err.code === 'ER_DUP_ENTRY') return res.status(400).json({ error: 'User Exists' });
    console.error(err);
    res.status(500).json({ error: 'Error connecting DB' });
  } finally {
    if (conn) conn.release();
  }
});

app.delete('/api/user/:iduser', async (req, res) => {
  const iduser = parseInt(req.params.iduser, 10);
  if (isNaN(iduser)) {
    return res.status(400).json({ error: 'Invalid user ID' });
  }

  let conn;
  try {
    conn = await pool.getConnection();
    const [result] = await conn.query('DELETE FROM users WHERE iduser = ?', [iduser]);

    if (result.affectedRows === 0) {
      return res.status(404).json({ error: 'User not found' });
    }

    res.status(200).json({ message: 'User deleted successfully' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Error deleting user' });
  } finally {
    if (conn) conn.release();
  }
});

app.get('/api/registrationslist', async (req, res) => {
  let conn;
  try {
    conn = await pool.getConnection();

    const sql = `
      SELECT 
        r.idregistration, 
        r2.firstname, 
        r2.lastnmae, 
        c.classname, 
        r2.uciid, 
        r.waitlist, 
        r.registrationstatus
      FROM registration r
      JOIN riders r2 ON r2.idrider = r.idrider
      JOIN payment p ON p.idpayment = r.idpayment
      JOIN classes c ON r2.idclass = c.idclass
    `;

    const [rows] = await conn.query(sql);

    res.status(200).json(rows);
  } catch (err) {
    console.error('Error fetching registrations:', err);
    res.status(500).json({ error: 'Error fetching registrations' });
  } finally {
    if (conn) conn.release();
  }
});

app.post('/api/subscriptionstokens/upload', async (req, res) => {
  const tokens = req.body.tokens;

  if (!Array.isArray(tokens) || tokens.length === 0) {
    return res.status(400).json({ error: 'No tokens provided' });
  }

  let conn;
  try {
    conn = await pool.getConnection();

    // Construimos consulta para insertar múltiples tokens
    // Ejemplo: INSERT INTO subscriptionstokens (token) VALUES (?), (?), (?)
    const values = tokens.map(token => [token]);
    const sql = 'INSERT INTO subscriptionstokens (token) VALUES ?';

    await conn.query(sql, [values]);

    res.status(200).json({ message: 'Tokens inserted successfully' });
  } catch (err) {
    console.error('Error inserting tokens:', err);
    res.status(500).json({ error: 'Error inserting tokens' });
  } finally {
    if (conn) conn.release();
  }
});

app.get('/api/tokenslist', async (req, res) => {
  let conn;
  try {
    conn = await pool.getConnection();

    const sql = `
    SELECT s.token, s.used, r.firstname , r.lastnmae, r.uciid, countryname , classname 
    FROM subscriptionstokens s 
    LEFT JOIN riders r ON s.idrider = r.idrider 
    left join countries c on c.idcountry  = r.idcountry
    left join classes c2 on c2.idclass  = r.idclass
    `;

    const [rows] = await conn.query(sql);

    res.status(200).json(rows);
  } catch (err) {
    res.status(500).json({ error: 'Error fetching tokens' });
  } finally {
    if (conn) conn.release();
  }
});

app.post('/api/saveregistration', async (req, res) => {

  const { uciid, idpayment, status } = req.body;
  let conn;
  try {
    conn = await pool.getConnection();
    await conn.query("INSERT INTO registration (idrider, idpayment, registrationstatus, waitlist) VALUES((select idrider from riders where uciid = (select merchantcode from payment where checkoutid = '"+idpayment+"')), (select idpayment from payment where checkoutid = '"+idpayment+"'), '"+status+"', (select waitlist from payment where checkoutid = '"+idpayment+"'))");
    res.status(201).json({ message: 'Registratios Saved' });
  } catch (err) {
    if (err.code === 'ER_DUP_ENTRY') return res.status(400).json({ error: 'Payment Exists' });
    console.error(err);
    res.status(500).json({ error: 'Error connecting DB' });
  } finally {
    if (conn) conn.release();
  }
});

app.post('/api/savewaitlist', async (req, res) => {

  const { uciid, idpayment, status } = req.body;
  let conn;
  try {
    conn = await pool.getConnection();
    await conn.query("INSERT INTO registration (idrider, idpayment, registrationstatus, waitlist) VALUES((select idrider from riders where uciid = (select merchantcode from payment where checkoutid = '"+idpayment+"')), (select idpayment from payment where checkoutid = '"+idpayment+"'), '"+status+"', 'Y')");
    res.status(201).json({ message: 'Registratios Saved' });
  } catch (err) {
    if (err.code === 'ER_DUP_ENTRY') return res.status(400).json({ error: 'Payment Exists' });
    console.error(err);
    res.status(500).json({ error: 'Error connecting DB' });
  } finally {
    if (conn) conn.release();
  }
});

// --- Configuración SSL ---

//const sslOptions = {
//  key: fs.readFileSync(path.resolve(__dirname, 'certs/privkey.pem')),    // Ruta a tu clave privada
//  cert: fs.readFileSync(path.resolve(__dirname, 'certs/cert.pem')),      // Ruta a tu certificado
//  ca: fs.readFileSync(path.resolve(__dirname, 'certs/chain.pem'))        // Ruta a la cadena intermedia (opcional)
//};

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log(`Servidor HTTP escuchando en el puerto ${PORT}`);
});