import asyncio
import io
import logging
import os
import secrets

import asyncpg
from aiogram import Bot, Dispatcher, F, Router
from aiogram.filters import Command, CommandStart
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import CallbackQuery, Message, InlineKeyboardButton, InlineKeyboardMarkup

from core import MAX_BYTES, EXTENSIONS, inspect_file, parse_hashes, valid_uid
from pathlib import PurePath

router = Router()
router.message.filter(F.chat.type == 'private')
router.callback_query.filter(F.message.chat.type == 'private')

SCHEMA = '''
CREATE TABLE IF NOT EXISTS checks (
    id BIGSERIAL PRIMARY KEY,
    code TEXT NOT NULL UNIQUE,
    tg_id BIGINT NOT NULL,
    uid TEXT NOT NULL,
    platform TEXT NOT NULL CHECK (platform IN ('iOS','Android')),
    status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','pending','reviewed','rejected')),
    file_ext TEXT,
    file_size INTEGER,
    sha256 TEXT,
    hash_match BOOLEAN,
    reviewer BIGINT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    reviewed_at TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS one_active_check ON checks(tg_id)
    WHERE status IN ('draft','pending');
'''

STATUS = {'draft': 'Черновик', 'pending': 'Ожидает администратора',
          'reviewed': 'Рассмотрено: допуск по представленным материалам',
          'rejected': 'Допуск не подтверждён'}


class Registration(StatesGroup):
    uid = State()


def keyboard(*rows):
    return InlineKeyboardMarkup(inline_keyboard=[
        [InlineKeyboardButton(text=label, callback_data=data) for label, data in row]
        for row in rows])


MENU = keyboard([('Начать проверку', 'new')], [('Мои проверки', 'history')])
CONSENT = ('Проверка добровольная. Сохраняются Telegram ID, заявленный PUBG UID, '
           'платформа, номер и результат проверки, а при отправке файла — его тип, '
           'размер и SHA-256. Администраторы видят эти данные. Бот не сканирует '
           'телефон и не хранит содержимое файла в своей БД. Сам файл отправляется '
           'через Telegram и может оставаться в переписке. Не отправляйте личные '
           'файлы, пароли и токены. /delete удаляет ваши записи из базы бота, '
           'но не из Telegram и резервных копий. Выбор платформы означает согласие.')


def report(row):
    if row['sha256'] is None:
        evidence = 'Файл не предоставлен.'
    else:
        result = ('Совпадение с настроенной базой хешей; требуется оценка' if row['hash_match']
                  else 'Совпадение с настроенной базой хешей не найдено')
        evidence = f"Файл: {row['file_ext']}, {row['file_size']} байт\nSHA-256: {row['sha256']}\n{result}."
    return (f"Проверка {row['code']}\nPUBG UID (со слов игрока): {row['uid']}\n"
            f"Платформа (со слов игрока): {row['platform']}\n"
            f"Статус: {STATUS[row['status']]}\n{evidence}\n"
            'Устройство и клиент PUBG не сканировались. Отсутствие читов не подтверждено.')


async def active(pool, tg_id):
    return await pool.fetchrow("SELECT * FROM checks WHERE tg_id=$1 AND status IN ('draft','pending')", tg_id)


async def show_active(message, row):
    if row['status'] == 'draft':
        await message.answer(report(row) + '\n\nПришлите один игровой CFG/INI/TXT/JSON (до 1 МБ) как документ либо продолжите без файла.',
                             reply_markup=keyboard([('Отправить без файла', 'submit')], [('Отменить черновик', 'cancel')]))
    else:
        await message.answer(report(row), reply_markup=MENU)


@router.message(CommandStart())
async def start(message: Message, state: FSMContext):
    await state.clear()
    await message.answer('RE9INE ANTICHEAT | PUBG MOBILE\nВерсия 0.1: приём материалов и ручная проверка.\nАвтоматического сканирования нет.', reply_markup=MENU)


@router.message(Command('myid'))
async def myid(message: Message):
    await message.answer(f'Ваш Telegram ID: {message.from_user.id}')


@router.callback_query(F.data == 'new')
async def new(callback: CallbackQuery, state: FSMContext, pool):
    await callback.answer()
    await state.clear()
    row = await active(pool, callback.from_user.id)
    if row:
        await show_active(callback.message, row)
        return
    await callback.message.answer(CONSENT, reply_markup=keyboard([('iPhone / iPad', 'os:iOS'), ('Android', 'os:Android')]))


@router.callback_query(F.data.in_({'os:iOS', 'os:Android'}))
async def platform(callback: CallbackQuery, state: FSMContext):
    await callback.answer()
    await state.set_state(Registration.uid)
    await state.update_data(platform=callback.data.split(':')[1])
    await callback.message.answer('Введите PUBG UID (только цифры).')


@router.message(Command('delete'))
async def delete(message: Message):
    await message.answer('Удалить все ваши записи из базы бота? Это не удалит сообщения Telegram.',
                         reply_markup=keyboard([('Удалить мои данные', 'delete:yes')]))


@router.callback_query(F.data == 'delete:yes')
async def delete_confirm(callback: CallbackQuery, pool, state: FSMContext):
    await pool.execute('DELETE FROM checks WHERE tg_id=$1', callback.from_user.id)
    await state.clear()
    await callback.answer('Записи удалены')
    await callback.message.answer('Записи удалены из рабочей базы бота.', reply_markup=MENU)


@router.message(Command('admin'))
async def admin(message: Message, pool, admins):
    if message.from_user.id not in admins:
        await message.answer('Доступ запрещён.')
        return
    rows = await pool.fetch("SELECT * FROM checks WHERE status='pending' ORDER BY id LIMIT 10")
    if not rows:
        await message.answer('Нет ожидающих проверок.')
    for row in rows:
        await message.answer(report(row), reply_markup=keyboard([
            ('Рассмотрено / допуск', f"review:{row['id']}:reviewed"),
            ('Не подтверждено', f"review:{row['id']}:rejected")]))


@router.callback_query(F.data.startswith('review:'))
async def review(callback: CallbackQuery, bot: Bot, pool, admins):
    if callback.from_user.id not in admins:
        await callback.answer('Доступ запрещён', show_alert=True)
        return
    parts = callback.data.split(':')
    if len(parts) != 3 or not parts[1].isdigit() or parts[2] not in {'reviewed','rejected'}:
        await callback.answer('Неверная команда')
        return
    row = await pool.fetchrow('''UPDATE checks SET status=$1, reviewer=$2, reviewed_at=now()
        WHERE id=$3 AND status='pending' RETURNING *''', parts[2], callback.from_user.id, int(parts[1]))
    if not row:
        await callback.answer('Уже рассмотрено или удалено')
        return
    await callback.answer('Решение сохранено')
    await callback.message.edit_text(report(row))
    try:
        await bot.send_message(row['tg_id'], report(row), reply_markup=MENU)
    except Exception:
        logging.warning('Could not notify player for check %s', row['code'])


@router.message(Registration.uid, F.text)
async def uid(message: Message, state: FSMContext, pool):
    value = message.text.strip()
    if not valid_uid(value):
        await message.answer('Введите от 5 до 20 цифр без пробелов.')
        return
    data = await state.get_data()
    if data.get('platform') not in {'iOS', 'Android'}:
        await state.clear()
        await message.answer('Начните заново: /start')
        return
    code = secrets.token_hex(8).upper()
    row = await pool.fetchrow('''INSERT INTO checks(code,tg_id,uid,platform) VALUES($1,$2,$3,$4)
        ON CONFLICT DO NOTHING RETURNING *''', code, message.from_user.id, value, data['platform'])
    await state.clear()
    row = row or await active(pool, message.from_user.id)
    if row:
        await show_active(message, row)
    else:
        await message.answer('Не удалось создать проверку. Попробуйте ещё раз: /start')


@router.message(F.document)
async def document(message: Message, bot: Bot, pool, known_hashes):
    row = await active(pool, message.from_user.id)
    if not row or row['status'] != 'draft':
        await message.answer('Сначала начните новую проверку: /start')
        return
    doc = message.document
    name = doc.file_name or ''
    if PurePath(name).suffix.lower() not in EXTENSIONS or doc.file_size is None or not 0 < doc.file_size <= MAX_BYTES:
        await message.answer('Допустимы CFG, INI, TXT, JSON до 1 МБ.')
        return
    try:
        buf = io.BytesIO()
        await bot.download(doc, destination=buf, timeout=30)
        data = buf.getvalue()
        suffix, digest, match = inspect_file(name, data, known_hashes)
    except ValueError as exc:
        await message.answer(str(exc))
        return
    except Exception:
        await message.answer('Не удалось получить файл. Попробуйте ещё раз.')
        return
    result = await pool.fetchrow('''UPDATE checks SET file_ext=$1,file_size=$2,sha256=$3,hash_match=$4,status='pending'
        WHERE id=$5 AND tg_id=$6 AND status='draft' RETURNING *''', suffix, len(data), digest, match, row['id'], message.from_user.id)
    await message.answer(report(result) if result else 'Проверка уже изменена.', reply_markup=MENU)


@router.callback_query(F.data == 'submit')
async def submit(callback: CallbackQuery, pool):
    row = await pool.fetchrow("UPDATE checks SET status='pending' WHERE tg_id=$1 AND status='draft' RETURNING *", callback.from_user.id)
    await callback.answer()
    await callback.message.answer(report(row) if row else 'Нет активного черновика.', reply_markup=MENU)


@router.callback_query(F.data == 'cancel')
async def cancel(callback: CallbackQuery, pool, state: FSMContext):
    await pool.execute("DELETE FROM checks WHERE tg_id=$1 AND status='draft'", callback.from_user.id)
    await state.clear()
    await callback.answer()
    await callback.message.answer('Черновик отменён, если он существовал.', reply_markup=MENU)


@router.callback_query(F.data == 'history')
async def history(callback: CallbackQuery, pool):
    rows = await pool.fetch('SELECT * FROM checks WHERE tg_id=$1 ORDER BY id DESC LIMIT 10', callback.from_user.id)
    await callback.answer()
    if not rows:
        await callback.message.answer('История пуста.', reply_markup=MENU)
    for row in rows:
        await callback.message.answer(report(row))


async def main():
    logging.basicConfig(level=logging.INFO)
    token = os.environ['BOT_TOKEN']
    admins = {int(x.strip()) for x in os.getenv('ADMIN_IDS', '').split(',') if x.strip()}
    known_hashes = parse_hashes(os.getenv('KNOWN_SHA256', ''))
    pool = await asyncpg.create_pool(os.environ['DATABASE_URL'], min_size=1, max_size=5)
    try:
        await pool.execute(SCHEMA)
        bot = Bot(token)
        dp = Dispatcher()
        dp.include_router(router)
        await bot.delete_webhook(drop_pending_updates=False)
        await dp.start_polling(bot, pool=pool, admins=admins, known_hashes=known_hashes)
    finally:
        await pool.close()


if __name__ == '__main__':
    asyncio.run(main())
