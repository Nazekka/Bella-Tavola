require('dotenv').config();
const express = require('express');
const cors = require('cors');
const Database = require('better-sqlite3');
const path = require('path');
const swaggerUi = require('swagger-ui-express');
const swaggerJsdoc = require('swagger-jsdoc');
const bcrypt = require('bcryptjs');
const session = require('express-session');

const app = express();
const PORT = 3000;

app.use(cors());
app.use(express.json());

app.use(session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        sameSite: 'lax',
        maxAge: 30 * 60 * 1000
    }
}));

const db = new Database(path.join(__dirname, 'bella_tavola.db'));

// ---------------- ТАБЛИЦА БЛЮД ----------------

db.prepare(`
    CREATE TABLE IF NOT EXISTS dishes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        description TEXT,
        price REAL NOT NULL,
        category TEXT,
        image TEXT
    )
`).run();

// ---------------- ТАБЛИЦА ПОЛЬЗОВАТЕЛЕЙ ----------------

db.prepare(`
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        password TEXT NOT NULL
    )
`).run();

// Миграция старой таблицы пользователей
const columns = db.prepare('PRAGMA table_info(users)').all();
const columnNames = columns.map(column => column.name);

if (!columnNames.includes('surname')) {
    db.exec("ALTER TABLE users ADD COLUMN surname TEXT DEFAULT ''");
}

if (!columnNames.includes('role')) {
    db.exec("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'");
}

if (!columnNames.includes('last_login')) {
    db.exec("ALTER TABLE users ADD COLUMN last_login TEXT");
}

if (!columnNames.includes('failed_attempts')) {
    db.exec('ALTER TABLE users ADD COLUMN failed_attempts INTEGER NOT NULL DEFAULT 0');
}

if (!columnNames.includes('lock_until')) {
    db.exec('ALTER TABLE users ADD COLUMN lock_until INTEGER DEFAULT 0');
}

// Назначение первого пользователя администратором,
// если в базе ещё нет администратора
const adminExists = db.prepare(
    "SELECT id FROM users WHERE role = 'admin' LIMIT 1"
).get();

if (!adminExists) {
    const firstUser = db.prepare(
        'SELECT id FROM users ORDER BY id ASC LIMIT 1'
    ).get();

    if (firstUser) {
        db.prepare(
            "UPDATE users SET role = 'admin' WHERE id = ?"
        ).run(firstUser.id);
    }
}

// ---------------- ПРОВЕРКА АВТОРИЗАЦИИ ----------------

function requireAuth(req, res, next) {
    if (!req.session.userId) {
        return res.status(401).json({
            message: 'Необходимо войти в систему'
        });
    }

    next();
}

// Проверка роли администратора
function requireAdmin(req, res, next) {
    if (!req.session.userId) {
        return res.status(401).json({
            message: 'Необходимо войти в систему'
        });
    }

    const user = db.prepare(
        'SELECT role FROM users WHERE id = ?'
    ).get(req.session.userId);

    if (!user || user.role !== 'admin') {
        return res.status(403).json({
            message: 'Доступ разрешён только администраторам'
        });
    }

    next();
}


/**
 * @swagger
 * components:
 *   securitySchemes:
 *     cookieAuth:
 *       type: apiKey
 *       in: cookie
 *       name: connect.sid
 *   schemas:
 *     Register:
 *       type: object
 *       required:
 *         - username
 *         - surname
 *         - password
 *         - confirmPassword
 *       properties:
 *         username:
 *           type: string
 *         surname:
 *           type: string
 *         password:
 *           type: string
 *         confirmPassword:
 *           type: string
 *     Login:
 *       type: object
 *       required:
 *         - username
 *         - password
 *       properties:
 *         username:
 *           type: string
 *         password:
 *           type: string
 */

/**
 * @swagger
 * /api/register:
 *   post:
 *     summary: Регистрация пользователя
 *     tags: [Authentication]
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             $ref: '#/components/schemas/Register'
 *     responses:
 *       201:
 *         description: Регистрация успешно завершена
 *       400:
 *         description: Ошибка в данных
 *       409:
 *         description: Пользователь уже существует
 */

/**
 * @swagger
 * /api/login:
 *   post:
 *     summary: Авторизация пользователя
 *     tags: [Authentication]
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             $ref: '#/components/schemas/Login'
 *     responses:
 *       200:
 *         description: Успешный вход
 *       401:
 *         description: Неверный логин или пароль
 *       423:
 *         description: Вход временно заблокирован
 */

/**
 * @swagger
 * /api/me:
 *   get:
 *     summary: Получение данных текущего пользователя
 *     tags: [Users]
 *     security:
 *       - cookieAuth: []
 *     responses:
 *       200:
 *         description: Данные пользователя
 *       401:
 *         description: Необходима авторизация
 */

/**
 * @swagger
 * /api/profile:
 *   put:
 *     summary: Редактирование профиля
 *     tags: [Users]
 *     security:
 *       - cookieAuth: []
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             properties:
 *               username:
 *                 type: string
 *               surname:
 *                 type: string
 *     responses:
 *       200:
 *         description: Профиль обновлён
 *       400:
 *         description: Некорректные данные
 *       409:
 *         description: Имя пользователя занято
 */

/**
 * @swagger
 * /api/change-password:
 *   put:
 *     summary: Изменение пароля
 *     tags: [Users]
 *     security:
 *       - cookieAuth: []
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             required:
 *               - oldPassword
 *               - newPassword
 *               - confirmPassword
 *             properties:
 *               oldPassword:
 *                 type: string
 *               newPassword:
 *                 type: string
 *               confirmPassword:
 *                 type: string
 *     responses:
 *       200:
 *         description: Пароль изменён
 *       400:
 *         description: Ошибка проверки пароля
 */

/**
 * @swagger
 * /api/logout:
 *   post:
 *     summary: Выход из аккаунта
 *     tags: [Authentication]
 *     security:
 *       - cookieAuth: []
 *     responses:
 *       200:
 *         description: Выход выполнен
 */

/**
 * @swagger
 * /api/dishes:
 *   get:
 *     summary: Получение списка блюд
 *     tags: [Dishes]
 *     responses:
 *       200:
 *         description: Список блюд
 *   post:
 *     summary: Добавление блюда
 *     tags: [Dishes]
 *     security:
 *       - cookieAuth: []
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             required:
 *               - name
 *               - price
 *             properties:
 *               name:
 *                 type: string
 *               description:
 *                 type: string
 *               price:
 *                 type: number
 *               category:
 *                 type: string
 *               image:
 *                 type: string
 *     responses:
 *       201:
 *         description: Блюдо добавлено
 *       401:
 *         description: Необходима авторизация
 *       403:
 *         description: Доступ запрещён
 */

/**
 * @swagger
 * /api/dishes/{id}:
 *   put:
 *     summary: Редактирование блюда
 *     tags: [Dishes]
 *     security:
 *       - cookieAuth: []
 *     parameters:
 *       - in: path
 *         name: id
 *         required: true
 *         schema:
 *           type: integer
 *     requestBody:
 *       required: true
 *       content:
 *         application/json:
 *           schema:
 *             type: object
 *             properties:
 *               name:
 *                 type: string
 *               description:
 *                 type: string
 *               price:
 *                 type: number
 *               category:
 *                 type: string
 *               image:
 *                 type: string
 *     responses:
 *       200:
 *         description: Блюдо обновлено
 *       404:
 *         description: Блюдо не найдено
 *   delete:
 *     summary: Удаление блюда
 *     tags: [Dishes]
 *     security:
 *       - cookieAuth: []
 *     parameters:
 *       - in: path
 *         name: id
 *         required: true
 *         schema:
 *           type: integer
 *     responses:
 *       200:
 *         description: Блюдо удалено
 *       404:
 *         description: Блюдо не найдено
 */



// ---------------- РЕГИСТРАЦИЯ ----------------

app.post('/api/register', async(req, res) => {
    const username = String(req.body.username || '').trim();
    const surname = String(req.body.surname || '').trim();
    const password = String(req.body.password || '');
    const confirmPassword = String(req.body.confirmPassword || '');

    if (!username || !surname || !password || !confirmPassword) {
        return res.status(400).json({
            message: 'Заполните все поля'
        });
    }

    if (
        password.length < 8 ||
        !/[A-Za-zА-Яа-яЁё]/.test(password) ||
        !/[0-9]/.test(password)
    ) {
        return res.status(400).json({
            message: 'Пароль должен содержать минимум 8 символов, буквы и цифры'
        });
    }

    if (password !== confirmPassword) {
        return res.status(400).json({
            message: 'Пароли не совпадают'
        });
    }

    try {
        const hashedPassword = await bcrypt.hash(password, 10);

        const result = db.prepare(`
            INSERT INTO users (username, surname, password, role)
            VALUES (?, ?, ?, 'user')
        `).run(username, surname, hashedPassword);

        // Если администраторов ещё нет,
        // первая учётная запись получает роль admin
        const adminExists = db.prepare(`
            SELECT id FROM users
            WHERE role = 'admin'
            LIMIT 1
        `).get();

        if (!adminExists) {
            db.prepare(`
                UPDATE users
                SET role = 'admin'
                WHERE id = ?
            `).run(result.lastInsertRowid);
        }

        return res.status(201).json({
            message: 'Регистрация успешно завершена'
        });

    } catch (error) {
        if (error.code === 'SQLITE_CONSTRAINT_UNIQUE') {
            return res.status(409).json({
                message: 'Такой пользователь уже существует'
            });
        }

        console.error('Ошибка регистрации:', error);

        return res.status(500).json({
            message: 'Ошибка регистрации'
        });
    }
});

// ---------------- ВХОД ----------------

app.post('/api/login', async(req, res) => {
    const username = String(req.body.username || '').trim();
    const password = String(req.body.password || '');

    if (!username || !password) {
        return res.status(400).json({
            message: 'Введите логин и пароль'
        });
    }

    try {
        const user = db.prepare(
            'SELECT * FROM users WHERE username = ?'
        ).get(username);

        if (!user) {
            return res.status(401).json({
                message: 'Неверный логин или пароль'
            });
        }

        const now = Date.now();

        // Проверка блокировки
        if (user.lock_until && user.lock_until > now) {
            const minutes = Math.ceil(
                (user.lock_until - now) / 60000
            );

            return res.status(423).json({
                message: `Вход временно заблокирован. Попробуйте через ${minutes} мин.`
            });
        }

        // Сброс блокировки после истечения времени
        if (user.lock_until && user.lock_until <= now) {
            db.prepare(`
                UPDATE users
                SET failed_attempts = 0, lock_until = 0
                WHERE id = ?
            `).run(user.id);
        }

        const passwordMatch = await bcrypt.compare(
            password,
            user.password
        );

        if (!passwordMatch) {
            const attempts =
                user.lock_until && user.lock_until <= now ?
                1 :
                user.failed_attempts + 1;

            // Пять неправильных попыток
            if (attempts >= 5) {
                db.prepare(`
                    UPDATE users
                    SET failed_attempts = 0, lock_until = ?
                    WHERE id = ?
                `).run(
                    now + 15 * 60 * 1000,
                    user.id
                );

                return res.status(423).json({
                    message: 'Слишком много попыток. Вход заблокирован на 15 минут.'
                });
            }

            db.prepare(`
                UPDATE users
                SET failed_attempts = ?
                WHERE id = ?
            `).run(attempts, user.id);

            return res.status(401).json({
                message: `Неверный логин или пароль. Осталось попыток: ${5 - attempts}`
            });
        }

        // Успешный вход
        db.prepare(`
            UPDATE users
            SET failed_attempts = 0,
                lock_until = 0,
                last_login = CURRENT_TIMESTAMP
            WHERE id = ?
        `).run(user.id);

        req.session.regenerate((error) => {
            if (error) {
                return res.status(500).json({
                    message: 'Не удалось создать сессию'
                });
            }

            req.session.userId = user.id;
            req.session.username = user.username;
            req.session.role = user.role;

            req.session.save((saveError) => {
                if (saveError) {
                    return res.status(500).json({
                        message: 'Не удалось сохранить сессию'
                    });
                }

                return res.json({
                    message: 'Вход выполнен успешно',
                    username: user.username,
                    role: user.role
                });
            });
        });

    } catch (error) {
        console.error('Ошибка авторизации:', error);

        return res.status(500).json({
            message: 'Ошибка авторизации'
        });
    }
});

// ---------------- ДАННЫЕ ПОЛЬЗОВАТЕЛЯ ----------------

// Получение информации о пользователе
app.get('/api/me', requireAuth, (req, res) => {
    try {
        const user = db.prepare(`
            SELECT id, username, surname, role, last_login
            FROM users
            WHERE id = ?
        `).get(req.session.userId);

        if (!user) {
            return res.status(404).json({
                message: 'Пользователь не найден'
            });
        }

        res.json(user);

    } catch (error) {
        console.error(error);

        res.status(500).json({
            message: 'Ошибка получения данных пользователя'
        });
    }
});

// ---------------- РЕДАКТИРОВАНИЕ ПРОФИЛЯ ----------------

app.put('/api/profile', requireAuth, (req, res) => {
    const username = String(req.body.username || '').trim();
    const surname = String(req.body.surname || '').trim();

    if (!username || !surname) {
        return res.status(400).json({
            message: 'Заполните имя пользователя и фамилию'
        });
    }

    try {
        db.prepare(`
            UPDATE users
            SET username = ?, surname = ?
            WHERE id = ?
        `).run(
            username,
            surname,
            req.session.userId
        );

        req.session.username = username;

        res.json({
            message: 'Профиль успешно обновлён'
        });

    } catch (error) {
        if (error.code === 'SQLITE_CONSTRAINT_UNIQUE') {
            return res.status(409).json({
                message: 'Это имя пользователя уже занято'
            });
        }

        console.error(error);

        res.status(500).json({
            message: 'Ошибка обновления профиля'
        });
    }
});

// ---------------- СМЕНА ПАРОЛЯ ----------------

app.put('/api/change-password', requireAuth, async(req, res) => {
    const oldPassword = String(req.body.oldPassword || '');
    const newPassword = String(req.body.newPassword || '');
    const confirmPassword = String(req.body.confirmPassword || '');

    if (!oldPassword || !newPassword || !confirmPassword) {
        return res.status(400).json({
            message: 'Заполните все поля'
        });
    }

    if (
        newPassword.length < 8 ||
        !/[A-Za-zА-Яа-яЁё]/.test(newPassword) ||
        !/[0-9]/.test(newPassword)
    ) {
        return res.status(400).json({
            message: 'Новый пароль должен содержать минимум 8 символов, буквы и цифры'
        });
    }

    if (newPassword !== confirmPassword) {
        return res.status(400).json({
            message: 'Новые пароли не совпадают'
        });
    }

    try {
        const user = db.prepare(
            'SELECT password FROM users WHERE id = ?'
        ).get(req.session.userId);

        if (!user) {
            return res.status(404).json({
                message: 'Пользователь не найден'
            });
        }

        const matches = await bcrypt.compare(
            oldPassword,
            user.password
        );

        if (!matches) {
            return res.status(400).json({
                message: 'Старый пароль введён неправильно'
            });
        }

        const hashedPassword = await bcrypt.hash(
            newPassword,
            10
        );

        db.prepare(`
            UPDATE users
            SET password = ?
            WHERE id = ?
        `).run(
            hashedPassword,
            req.session.userId
        );

        return res.json({
            message: 'Пароль успешно изменён'
        });

    } catch (error) {
        console.error('Ошибка смены пароля:', error);

        return res.status(500).json({
            message: 'Не удалось изменить пароль'
        });
    }
});

// ---------------- ВЫХОД ----------------

app.post('/api/logout', requireAuth, (req, res) => {
    req.session.destroy((error) => {
        if (error) {
            return res.status(500).json({
                message: 'Ошибка при выходе из системы'
            });
        }

        res.clearCookie('connect.sid');

        res.json({
            message: 'Вы вышли из системы'
        });
    });
});

// ---------------- ЗАЩИЩЁННЫЕ СТРАНИЦЫ ----------------

// Страница профиля
app.get('/profile.html', (req, res) => {
    if (!req.session.userId) {
        return res.redirect('/login.html');
    }

    res.sendFile(
        path.join(__dirname, 'profile.html')
    );
});

// Страница администратора
app.get('/admin.html', (req, res) => {
    if (!req.session.userId) {
        return res.redirect('/login.html');
    }

    const user = db.prepare(
        'SELECT role FROM users WHERE id = ?'
    ).get(req.session.userId);

    if (!user || user.role !== 'admin') {
        return res.redirect('/profile.html');
    }

    res.sendFile(
        path.join(__dirname, 'admin.html')
    );
});

// ---------------- SWAGGER ----------------

const swaggerOptions = {
    definition: {
        openapi: '3.0.0',
        info: {
            title: 'Bella Tavola API',
            version: '1.0.0',
            description: 'API для управления меню ресторана Bella Tavola'
        },
        servers: [{
            url: 'http://localhost:3000'
        }]
    },
    apis: [__filename]
};

const swaggerSpec = swaggerJsdoc(swaggerOptions);

app.use(
    '/api-docs',
    swaggerUi.serve,
    swaggerUi.setup(swaggerSpec)
);

// ---------------- API МЕНЮ ----------------

// Получение блюд
app.get('/api/dishes', (req, res) => {
    try {
        const dishes = db.prepare(
            'SELECT * FROM dishes'
        ).all();

        res.json(dishes);

    } catch (error) {
        console.error(error);

        res.status(500).json({
            error: 'Не удалось получить список блюд'
        });
    }
});

// Добавление блюда
app.post('/api/dishes', requireAdmin, (req, res) => {
    const {
        name,
        description,
        price,
        category,
        image
    } = req.body;

    if (!name ||
        price === undefined ||
        !Number.isFinite(Number(price)) ||
        Number(price) < 0
    ) {
        return res.status(400).json({
            error: 'Проверьте название и цену блюда'
        });
    }

    try {
        const result = db.prepare(`
            INSERT INTO dishes
            (name, description, price, category, image)
            VALUES (?, ?, ?, ?, ?)
        `).run(
            name,
            description || '',
            Number(price),
            category || '',
            image || ''
        );

        res.status(201).json({
            message: 'Блюдо успешно добавлено',
            id: result.lastInsertRowid
        });

    } catch (error) {
        console.error(error);

        res.status(500).json({
            error: 'Не удалось добавить блюдо'
        });
    }
});

// Редактирование блюда
app.put('/api/dishes/:id', requireAdmin, (req, res) => {
    const {
        name,
        description,
        price,
        category,
        image
    } = req.body;

    const id = Number(req.params.id);

    if (!Number.isInteger(id) ||
        id <= 0 ||
        !name ||
        price === undefined ||
        !Number.isFinite(Number(price)) ||
        Number(price) < 0
    ) {
        return res.status(400).json({
            error: 'Некорректные данные'
        });
    }

    try {
        const result = db.prepare(`
            UPDATE dishes
            SET name = ?,
                description = ?,
                price = ?,
                category = ?,
                image = ?
            WHERE id = ?
        `).run(
            name,
            description || '',
            Number(price),
            category || '',
            image || '',
            id
        );

        if (result.changes === 0) {
            return res.status(404).json({
                error: 'Блюдо не найдено'
            });
        }

        res.json({
            message: 'Блюдо успешно обновлено'
        });

    } catch (error) {
        console.error(error);

        res.status(500).json({
            error: 'Не удалось обновить блюдо'
        });
    }
});

// Удаление блюда
app.delete('/api/dishes/:id', requireAdmin, (req, res) => {
    const id = Number(req.params.id);

    if (!Number.isInteger(id) || id <= 0) {
        return res.status(400).json({
            error: 'Некорректный ID'
        });
    }

    try {
        const result = db.prepare(
            'DELETE FROM dishes WHERE id = ?'
        ).run(id);

        if (result.changes === 0) {
            return res.status(404).json({
                error: 'Блюдо не найдено'
            });
        }

        res.json({
            message: 'Блюдо успешно удалено'
        });

    } catch (error) {
        console.error(error);

        res.status(500).json({
            error: 'Не удалось удалить блюдо'
        });
    }
});

// ---------------- НАЧАЛЬНОЕ МЕНЮ ----------------

const initialDishes = [{
        name: 'Breakfast',
        description: 'Яйца, свежий хлеб, сезонные продукты и напитки.',
        price: 3900,
        category: 'Breakfast',
        image: 'images/breakfast.jpg'
    },
    {
        name: 'Carbonara',
        description: 'Паста, сливочный соус, пармезан и ароматные специи.',
        price: 4900,
        category: 'Pasta',
        image: 'images/carbonara.jpg'
    },
    {
        name: 'Margherita',
        description: 'Томаты, моцарелла, базилик и оливковое масло.',
        price: 4200,
        category: 'Pizza',
        image: 'images/margarita.jpg'
    },
    {
        name: 'Lasagna',
        description: 'Паста, мясная начинка, томатный соус и сыр.',
        price: 5200,
        category: 'Pasta',
        image: 'images/lasagna.jpg'
    },
    {
        name: 'Insalata',
        description: 'Свежая зелень, овощи, оливки и лёгкая заправка.',
        price: 3700,
        category: 'Salad',
        image: 'images/salad.jpg'
    },
    {
        name: 'Italian Chicken',
        description: 'Нежное куриное филе, овощи и итальянские специи.',
        price: 5600,
        category: 'Main Course',
        image: 'images/dish-chicken.jpg'
    }
];

const insertDish = db.prepare(`
    INSERT INTO dishes
    (name, description, price, category, image)
    VALUES (@name, @description, @price, @category, @image)
`);

const updateDish = db.prepare(`
    UPDATE dishes
    SET description = @description,
        price = @price,
        category = @category,
        image = @image
    WHERE name = @name
`);

const seedDishes = db.transaction(() => {
    for (const dish of initialDishes) {
        const existing = db.prepare(
            'SELECT id FROM dishes WHERE name = ?'
        ).get(dish.name);

        if (existing) {
            updateDish.run(dish);
        } else {
            insertDish.run(dish);
        }
    }
});

seedDishes();

// ---------------- ГЛАВНАЯ СТРАНИЦА ----------------

app.get('/', (req, res) => {
    res.sendFile(
        path.join(__dirname, 'index.html')
    );
});

// Статические файлы
app.use(express.static(__dirname));

// ---------------- ОБРАБОТКА ОШИБОК ----------------

app.use((err, req, res, next) => {
    console.error('Ошибка сервера:', err);

    res.status(500).json({
        message: 'Внутренняя ошибка сервера'
    });
});

// ---------------- SWAGGER JSON ----------------

app.get('/swagger.json', (req, res) => {
    res.json(swaggerSpec);
});

// ---------------- ЗАПУСК СЕРВЕРА ----------------

if (require.main === module) {
    app.listen(PORT, () => {
        console.log(
            `Bella Tavola server running at http://localhost:${PORT}`
        );
    });
}

// Экспорт приложения для автоматического тестирования
module.exports = app;