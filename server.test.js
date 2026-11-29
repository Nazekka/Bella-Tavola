const { test } = require('node:test');
const assert = require('node:assert/strict');
const request = require('supertest');
const app = require('./server');

// Проверка главной страницы
test('Главная страница должна открываться', async() => {
    const response = await request(app).get('/');

    assert.equal(response.status, 200);
});

// Проверка получения списка блюд
test('API должен возвращать список блюд', async() => {
    const response = await request(app).get('/api/dishes');

    assert.equal(response.status, 200);
    assert.ok(Array.isArray(response.body));
});

// Проверка защиты личного кабинета
test('Неавторизованный пользователь не должен получать профиль', async() => {
    const response = await request(app).get('/api/me');

    assert.equal(response.status, 401);
});

// Проверка защиты добавления блюд
test('Неавторизованный пользователь не должен добавлять блюда', async() => {
    const response = await request(app)
        .post('/api/dishes')
        .send({
            name: 'Test Pizza',
            price: 2000
        });

    assert.equal(response.status, 401);
});