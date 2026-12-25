import ReactDOM from 'react-dom/client';
import { BrowserRouter } from 'react-router-dom';
import dayjs from 'dayjs';
import 'dayjs/locale/zh-cn';
import App from './App';
import { ThemeProvider } from './theme';
import './styles/global.css';

dayjs.locale('zh-cn');

const rootElement = document.getElementById('root');

// 不启用 StrictMode：Leaflet 容器在二次挂载后不会重建，会导致攻击地图空白
if (rootElement) {
  ReactDOM.createRoot(rootElement).render(
    <ThemeProvider>
      <BrowserRouter>
        <App />
      </BrowserRouter>
    </ThemeProvider>,
  );
}
