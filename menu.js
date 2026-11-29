async function loadMenu() {
    const menuList = document.getElementById('menuList');
    const menuTableBody = document.getElementById('menuTableBody');

    try {
        const response = await fetch('/api/dishes');

        if (!response.ok) {
            throw new Error('Не удалось загрузить меню');
        }

        const dishes = await response.json();

        // Очищаем старые карточки и строки таблицы
        menuList.replaceChildren();
        menuTableBody.replaceChildren();

        if (dishes.length === 0) {
            const message = document.createElement('p');
            message.textContent = 'В меню пока нет блюд.';
            menuList.appendChild(message);
            return;
        }

        dishes.forEach(dish => {
            // Создаём карточку блюда
            const card = document.createElement('div');
            card.className = 'menu-row';

            if (dish.image) {
                const image = document.createElement('img');
                image.className = 'menu-row-image';
                image.src = dish.image;
                image.alt = dish.name;
                card.appendChild(image);
            }

            const content = document.createElement('div');
            content.className = 'menu-row-content';

            const name = document.createElement('h3');
            name.textContent = dish.name;

            const description = document.createElement('p');
            description.textContent = dish.description || '';

            const price = document.createElement('p');
            price.className = 'price';
            price.textContent = `${Number(dish.price).toLocaleString('ru-RU')} ₸`;

            content.append(name, description, price);
            card.appendChild(content);
            menuList.appendChild(card);

            // Добавляем блюдо в таблицу
            const row = document.createElement('tr');

            const nameCell = document.createElement('td');
            nameCell.textContent = dish.name;

            const categoryCell = document.createElement('td');
            categoryCell.textContent = dish.category || '-';

            const priceCell = document.createElement('td');
            priceCell.textContent =
                `${Number(dish.price).toLocaleString('ru-RU')} ₸`;

            row.append(categoryCell, nameCell, priceCell);
            menuTableBody.appendChild(row);
        });

    } catch (error) {
        console.error('Ошибка загрузки меню:', error);
        menuList.textContent = 'Не удалось загрузить меню. Попробуйте позже.';
    }
}

document.addEventListener('DOMContentLoaded', loadMenu);