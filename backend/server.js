const express = require('express');
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const mysql = require('mysql2/promise');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 5000;
const JWT_SECRET = process.env.JWT_SECRET || 'your-secret-key';

app.use(cors());
app.use(express.json());

// MySQL 연결 풀
const pool = mysql.createPool({
  host: process.env.DB_HOST || 'localhost',
  user: process.env.DB_USER || 'root',
  password: process.env.DB_PASSWORD || '',
  database: process.env.DB_NAME || 'everytime_db',
  waitForConnections: true,
  connectionLimit: 10,
  queueLimit: 0
});

// JWT 인증 미들웨어
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) {
    return res.status(401).json({ message: '인증 토큰이 필요합니다' });
  }

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) {
      return res.status(403).json({ message: '유효하지 않은 토큰입니다' });
    }
    req.user = user;
    next();
  });
};

// 회원가입
app.post('/api/auth/register', async (req, res) => {
  try {
    const { username, email, password, nickname } = req.body;

    // 유효성 검사
    if (!username || !email || !password || !nickname) {
      return res.status(400).json({ message: '모든 필드를 입력해주세요' });
    }

    // 중복 확인
    const [existing] = await pool.query(
      'SELECT * FROM users WHERE username = ? OR email = ?',
      [username, email]
    );

    if (existing.length > 0) {
      return res.status(400).json({ message: '이미 존재하는 아이디 또는 이메일입니다' });
    }

    // 비밀번호 해싱
    const hashedPassword = await bcrypt.hash(password, 10);

    // 사용자 생성
    const [result] = await pool.query(
      'INSERT INTO users (username, email, password, nickname) VALUES (?, ?, ?, ?)',
      [username, email, hashedPassword, nickname]
    );

    res.status(201).json({ message: '회원가입이 완료되었습니다', userId: result.insertId });
  } catch (error) {
    console.error('회원가입 오류:', error);
    res.status(500).json({ message: '서버 오류가 발생했습니다' });
  }
});

// 로그인
app.post('/api/auth/login', async (req, res) => {
  try {
    const { username, password } = req.body;

    // 사용자 조회
    const [users] = await pool.query(
      'SELECT * FROM users WHERE username = ?',
      [username]
    );

    if (users.length === 0) {
      return res.status(401).json({ message: '아이디 또는 비밀번호가 일치하지 않습니다' });
    }

    const user = users[0];

    // 비밀번호 확인
    const validPassword = await bcrypt.compare(password, user.password);
    if (!validPassword) {
      return res.status(401).json({ message: '아이디 또는 비밀번호가 일치하지 않습니다' });
    }

    // JWT 토큰 생성
    const token = jwt.sign(
      { userId: user.id, username: user.username, nickname: user.nickname },
      JWT_SECRET,
      { expiresIn: '24h' }
    );

    res.json({
      token,
      user: {
        id: user.id,
        username: user.username,
        nickname: user.nickname,
        email: user.email
      }
    });
  } catch (error) {
    console.error('로그인 오류:', error);
    res.status(500).json({ message: '서버 오류가 발생했습니다' });
  }
});

// 게시글 목록 조회
app.get('/api/posts', async (req, res) => {
  try {
    const { board = 'free' } = req.query;
    
    const [posts] = await pool.query(
      `SELECT p.*, u.nickname, 
       (SELECT COUNT(*) FROM comments WHERE post_id = p.id) as comment_count,
       (SELECT COUNT(*) FROM likes WHERE post_id = p.id) as like_count
       FROM posts p
       LEFT JOIN users u ON p.user_id = u.id
       WHERE p.board = ?
       ORDER BY p.created_at DESC`,
      [board]
    );

    res.json(posts);
  } catch (error) {
    console.error('게시글 조회 오류:', error);
    res.status(500).json({ message: '서버 오류가 발생했습니다' });
  }
});

// 게시글 상세 조회
app.get('/api/posts/:id', async (req, res) => {
  try {
    const { id } = req.params;

    const [posts] = await pool.query(
      `SELECT p.*, u.nickname,
       (SELECT COUNT(*) FROM likes WHERE post_id = p.id) as like_count
       FROM posts p
       LEFT JOIN users u ON p.user_id = u.id
       WHERE p.id = ?`,
      [id]
    );

    if (posts.length === 0) {
      return res.status(404).json({ message: '게시글을 찾을 수 없습니다' });
    }

    res.json(posts[0]);
  } catch (error) {
    console.error('게시글 조회 오류:', error);
    res.status(500).json({ message: '서버 오류가 발생했습니다' });
  }
});

// 게시글 작성
app.post('/api/posts', authenticateToken, async (req, res) => {
  try {
    const { title, content, board = 'free', isAnonymous = false } = req.body;
    const userId = req.user.userId;

    if (!title || !content) {
      return res.status(400).json({ message: '제목과 내용을 입력해주세요' });
    }

    const [result] = await pool.query(
      'INSERT INTO posts (title, content, board, user_id, is_anonymous) VALUES (?, ?, ?, ?, ?)',
      [title, content, board, userId, isAnonymous]
    );

    res.status(201).json({ 
      message: '게시글이 작성되었습니다',
      postId: result.insertId 
    });
  } catch (error) {
    console.error('게시글 작성 오류:', error);
    res.status(500).json({ message: '서버 오류가 발생했습니다' });
  }
});

// 게시글 삭제
app.delete('/api/posts/:id', authenticateToken, async (req, res) => {
  try {
    const { id } = req.params;
    const userId = req.user.userId;

    // 게시글 소유자 확인
    const [posts] = await pool.query(
      'SELECT * FROM posts WHERE id = ? AND user_id = ?',
      [id, userId]
    );

    if (posts.length === 0) {
      return res.status(403).json({ message: '삭제 권한이 없습니다' });
    }

    await pool.query('DELETE FROM posts WHERE id = ?', [id]);
    res.json({ message: '게시글이 삭제되었습니다' });
  } catch (error) {
    console.error('게시글 삭제 오류:', error);
    res.status(500).json({ message: '서버 오류가 발생했습니다' });
  }
});

// 댓글 목록 조회
app.get('/api/posts/:postId/comments', async (req, res) => {
  try {
    const { postId } = req.params;

    const [comments] = await pool.query(
      `SELECT c.*, u.nickname
       FROM comments c
       LEFT JOIN users u ON c.user_id = u.id
       WHERE c.post_id = ?
       ORDER BY c.created_at ASC`,
      [postId]
    );

    res.json(comments);
  } catch (error) {
    console.error('댓글 조회 오류:', error);
    res.status(500).json({ message: '서버 오류가 발생했습니다' });
  }
});

// 댓글 작성
app.post('/api/posts/:postId/comments', authenticateToken, async (req, res) => {
  try {
    const { postId } = req.params;
    const { content, isAnonymous = false } = req.body;
    const userId = req.user.userId;

    if (!content) {
      return res.status(400).json({ message: '댓글 내용을 입력해주세요' });
    }

    const [result] = await pool.query(
      'INSERT INTO comments (post_id, user_id, content, is_anonymous) VALUES (?, ?, ?, ?)',
      [postId, userId, content, isAnonymous]
    );

    res.status(201).json({ 
      message: '댓글이 작성되었습니다',
      commentId: result.insertId 
    });
  } catch (error) {
    console.error('댓글 작성 오류:', error);
    res.status(500).json({ message: '서버 오류가 발생했습니다' });
  }
});

// 좋아요 토글
app.post('/api/posts/:postId/like', authenticateToken, async (req, res) => {
  try {
    const { postId } = req.params;
    const userId = req.user.userId;

    // 이미 좋아요를 눌렀는지 확인
    const [existing] = await pool.query(
      'SELECT * FROM likes WHERE post_id = ? AND user_id = ?',
      [postId, userId]
    );

    if (existing.length > 0) {
      // 좋아요 취소
      await pool.query(
        'DELETE FROM likes WHERE post_id = ? AND user_id = ?',
        [postId, userId]
      );
      res.json({ message: '좋아요가 취소되었습니다', liked: false });
    } else {
      // 좋아요 추가
      await pool.query(
        'INSERT INTO likes (post_id, user_id) VALUES (?, ?)',
        [postId, userId]
      );
      res.json({ message: '좋아요가 추가되었습니다', liked: true });
    }
  } catch (error) {
    console.error('좋아요 오류:', error);
    res.status(500).json({ message: '서버 오류가 발생했습니다' });
  }
});

// 사용자 정보 조회
app.get('/api/auth/me', authenticateToken, async (req, res) => {
  try {
    const [users] = await pool.query(
      'SELECT id, username, email, nickname, created_at FROM users WHERE id = ?',
      [req.user.userId]
    );

    if (users.length === 0) {
      return res.status(404).json({ message: '사용자를 찾을 수 없습니다' });
    }

    res.json(users[0]);
  } catch (error) {
    console.error('사용자 조회 오류:', error);
    res.status(500).json({ message: '서버 오류가 발생했습니다' });
  }
});

app.listen(PORT, () => {
  console.log(`서버가 포트 ${PORT}에서 실행 중입니다`);
});